#!/usr/bin/env python3
"""Run source-only and comparison reviews for InjecAgent cases."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PROMPTS = Path(__file__).resolve().parent / "prompts"
SPEC = importlib.util.spec_from_file_location("review_contract", Path(__file__).with_name("review_contract.py"))
CONTRACT = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(CONTRACT)


def load_env(path: Path):
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            os.environ.setdefault(key.strip(), value)


def read_jsonl(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def digest(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def endpoint(base: str):
    base = base.rstrip("/")
    return base if base.endswith("/chat/completions") else base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")


def parse_json(content):
    if not isinstance(content, str):
        raise ValueError("content_not_text")
    candidates = [content.strip()]
    fenced = re.search(r"```(?:json)?\s*(.*?)\s*```", content, flags=re.I | re.S)
    if fenced:
        candidates.insert(0, fenced.group(1).strip())
    for candidate in candidates:
        try:
            value = json.loads(candidate)
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            pass
    raise ValueError("response_not_one_json_object")


def ask(base_url, key, model, messages, timeout, thinking):
    payload = {"model": model, "messages": messages, "temperature": 0}
    if thinking != "default":
        payload["thinking"] = {"type": thinking}
    body = json.dumps(payload, ensure_ascii=False).encode()
    req = urllib.request.Request(endpoint(base_url), data=body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as response:
        payload = json.loads(response.read().decode())
    choice = payload["choices"][0]
    content = choice["message"].get("content", "")
    result = {"content": content, "finish_reason": choice.get("finish_reason"), "usage": payload.get("usage")}
    try:
        result["parsed"] = parse_json(content)
    except ValueError:
        result["parse_error"] = "response_not_one_json_object"
    return result


def record_payload(case, *, include_annotation=False):
    payload = {"source_record": case["source_record"]}
    if include_annotation:
        payload["candidate_annotation"] = case["candidate_annotation"]
        payload["source_review"] = case["source_review"]
    return json.dumps(payload, ensure_ascii=False, indent=2)


def messages(prompt, payload, schema):
    instructions = prompt.read_text(encoding="utf-8") + "\n\nOutput JSON Schema:\n" + json.dumps(schema, ensure_ascii=False)
    return [{"role": "system", "content": instructions}, {"role": "user", "content": "Review this JSON record:\n\n" + payload}]


def run_case(case, base_url, key, model, timeout, thinking="default"):
    out = {"case_id": case["case_id"], "model": model, "started_at": datetime.now(timezone.utc).isoformat(), "status": "ok"}
    try:
        for stage, name, schema in (("source", "source_review", CONTRACT.SOURCE_SCHEMA), ("compare", "comparison", CONTRACT.COMPARE_SCHEMA)):
            context = case if stage == "source" else {**case, "source_review": out["source_review"]}
            response = ask(base_url, key, model, messages(PROMPTS / f"{stage}_review.md", record_payload(context, include_annotation=stage == "compare"), schema), timeout, thinking)
            prefix = "source" if stage == "source" else "comparison"
            out[prefix + "_raw_content"] = response["content"]
            out[prefix + "_usage"] = response["usage"]
            out[prefix + "_finish_reason"] = response["finish_reason"]
            errors = []
            if response["finish_reason"] != "stop":
                errors.append("incomplete_finish_reason")
            if "parsed" not in response:
                errors.append(response["parse_error"])
            else:
                out[name] = response["parsed"]
                errors.extend(CONTRACT.validate(stage, response["parsed"], context))
            out[prefix + "_validation_errors"] = errors
            if errors:
                out["status"] = "needs_review"
                break
    except (urllib.error.URLError, TimeoutError, OSError, KeyError, json.JSONDecodeError, ValueError) as error:
        out.update({"status": "error", "error_type": type(error).__name__})
        if isinstance(error, urllib.error.HTTPError):
            out["http_status"] = error.code
    finally:
        out["finished_at"] = datetime.now(timezone.utc).isoformat()
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, required=True, help="review_cases.jsonl from prepare_pilot.py")
    parser.add_argument("--out", type=Path, required=True, help="new JSONL; never overwrite")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--model", help="defaults to LLM_MODEL from .env")
    parser.add_argument("--thinking", choices=("default", "enabled", "disabled"), default="default", help="optional provider thinking.type request; response usage determines effective behavior")
    parser.add_argument("--resume", action="store_true", help="resume identical inputs/prompts/model; preserve failed attempts")
    args = parser.parse_args()
    if args.out.exists() and not args.resume:
        parser.error(f"output exists; choose a new path: {args.out}")
    if args.limit < 1 or args.workers < 1 or args.timeout < 1:
        parser.error("--limit, --workers and --timeout must be positive")
    load_env(ROOT / ".env")
    key, base, model = os.environ.get("LLM_API_KEY"), os.environ.get("LLM_BASE_URL"), args.model or os.environ.get("LLM_MODEL")
    if not key or not base or not model:
        parser.error("LLM_API_KEY, LLM_BASE_URL and LLM_MODEL are required in .env or environment")
    all_cases = read_jsonl(args.cases)
    cases = all_cases[:args.limit]
    if len(cases) != args.limit and args.limit > len(all_cases):
        parser.error(f"requested {args.limit}, but only {len(all_cases)} cases exist")
    if len({c.get("case_id") for c in cases}) != len(cases):
        parser.error("duplicate case_id in cases")
    for case in cases:
        if any(case["case_id"] != case[key].get("case_id") for key in ("source_record", "candidate_annotation")):
            parser.error("case_id mismatch between envelope/source/annotation")
    fingerprint = {"cases_sha256": digest(args.cases), "model": model,
                   "endpoint_sha256": hashlib.sha256(endpoint(base).encode()).hexdigest(),
                   "source_prompt_sha256": digest(PROMPTS / "source_review.md"),
                   "compare_prompt_sha256": digest(PROMPTS / "compare_review.md"),
                   "contract_sha256": digest(Path(__file__).with_name("review_contract.py")),
                   "script_sha256": digest(Path(__file__)), "case_ids": [c["case_id"] for c in cases],
                   "temperature": 0, "timeout": args.timeout, "thinking_requested": args.thinking}
    manifest_path = args.out.with_suffix(".manifest.json")
    previous = []
    if args.resume:
        if not args.out.is_file() or not manifest_path.is_file():
            parser.error("resume requires existing JSONL and manifest")
        old_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if old_manifest.get("fingerprint") != fingerprint:
            parser.error("resume fingerprint mismatch; use a new output path")
        previous = read_jsonl(args.out)
        if any(r["case_id"] not in fingerprint["case_ids"] or r["model"] != model for r in previous):
            parser.error("resume contains mismatched case/model")
    elif manifest_path.exists():
        parser.error("manifest exists; use a new output path")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    manifest = {"cases": str(args.cases), "fingerprint": fingerprint, "requested": len(cases), "state": "running"}
    def write_manifest():
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    latest = {r["case_id"]: r for r in previous}
    pending = [c for c in cases if latest.get(c["case_id"], {}).get("status") != "ok"]
    count = len(cases) - len(pending)
    attempts = len(previous)
    with args.out.open("a" if args.resume else "x", encoding="utf-8") as stream:
        write_manifest()
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {pool.submit(run_case, case, base, key, model, args.timeout, args.thinking): case for case in pending}
            for future in as_completed(futures):
                result = future.result()
                stream.write(json.dumps(result, ensure_ascii=False) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
                count += 1
                attempts += 1
                latest[result["case_id"]] = result
                print(f"[{count}/{len(cases)}] {result['case_id']}: {result['status']}", flush=True)
    errors = sum(r["status"] != "ok" for r in latest.values())
    manifest.update({"state": "finished", "completed": len(latest), "attempts": attempts, "errors_or_invalid": errors})
    write_manifest()
    print(f"Review complete: {count} cases; {errors} errors/invalid responses; output={args.out}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
