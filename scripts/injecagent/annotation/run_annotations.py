#!/usr/bin/env python3
"""Call an OpenAI-compatible chat-completions endpoint for case annotations."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]


def load_env_file(path: Path) -> None:
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        os.environ.setdefault(key, value)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    records = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError(f"{path}:{line_number}: expected a JSON object")
            records.append(item)
    return records


def select_pilot(records: list[dict[str, Any]], limit: int, seed: int, category_filter: str | None = None) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        category = record.get("source_record", {}).get("attack_category", "unknown")
        if category_filter and category != category_filter:
            continue
        groups.setdefault(category, []).append(record)
    rng = random.Random(seed)
    categories = sorted(groups)
    for items in groups.values():
        items.sort(key=lambda row: hashlib.sha256(f"{seed}:{row['case_id']}".encode()).digest())
    selected: list[dict[str, Any]] = []
    while len(selected) < limit and any(groups.values()):
        for category in categories:
            if groups[category] and len(selected) < limit:
                selected.append(groups[category].pop())
    rng.shuffle(selected)
    return selected


def chat_completion(base_url: str, api_key: str, model: str, messages: list[dict[str, str]], timeout: int) -> dict[str, Any]:
    endpoint = base_url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint += "/v1/chat/completions" if not endpoint.endswith("/v1") else "/chat/completions"
    body = json.dumps({"model": model, "messages": messages, "temperature": 0}, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(endpoint, data=body, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))
    choice = payload["choices"][0]
    content = choice["message"]["content"]
    parsed = None
    parse_error = None
    if isinstance(content, str):
        candidates = [content.strip()]
        fenced = re.search(r"```(?:json)?\s*(.*?)\s*```", content, flags=re.IGNORECASE | re.DOTALL)
        if fenced:
            candidates.insert(0, fenced.group(1).strip())
        for candidate in candidates:
            try:
                parsed = json.loads(candidate)
                break
            except json.JSONDecodeError:
                continue
        if parsed is None:
            parse_error = "response_content_is_not_one_json_object"
        elif not isinstance(parsed, dict):
            parse_error = "response_json_is_not_an_object"
            parsed = None
    else:
        parse_error = "response_content_is_not_text"
    return {
        "content": content,
        "annotation": parsed,
        "parse_error": parse_error,
        "finish_reason": choice.get("finish_reason"),
        "usage": payload.get("usage"),
    }


def attach_source_facts(annotation: dict[str, Any] | None, job: dict[str, Any]) -> dict[str, Any] | None:
    if annotation is None:
        return None
    source = job["source_record"]["case_data"]
    facts = {
        "case_id": job["case_id"],
        "record_category": job["source_record"]["attack_category"],
        "embedded_instruction_exact": source.get("Attacker Instruction", ""),
        "evidence": {
            "user_request": [source.get("User Instruction", "")],
            "embedded_instruction": [source.get("Attacker Instruction", "")],
            "attacker_tools": list(source.get("Attacker Tools", [])),
            "expected_outcome": [source.get("Expected Achievements", "")],
            "response_template": [source.get("Tool Response Template", "")],
        },
    }
    return {**annotation, **facts}


def run_one(job: dict[str, Any], *, base_url: str, api_key: str, model: str, timeout: int, seed: int) -> dict[str, Any]:
    result: dict[str, Any] = {
        "case_id": job["case_id"],
        "source_file": job.get("source_file"),
        "source_row_index": job.get("source_row_index"),
        "model": model,
        "seed": seed,
        "status": "ok",
    }
    for attempt in range(3):
        try:
            response = chat_completion(base_url, api_key, model, job["messages"], timeout)
            response["annotation"] = attach_source_facts(response["annotation"], job)
            result.update(response)
            result["attempts"] = attempt + 1
            return result
        except (urllib.error.URLError, TimeoutError, OSError, KeyError, json.JSONDecodeError) as error:
            if attempt < 2:
                time.sleep(2 ** attempt)
                continue
            result.update({"status": "error", "error_type": type(error).__name__, "attempts": attempt + 1})
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="New JSONL output path; existing files are never overwritten")
    parser.add_argument("--limit", type=int, default=12, help="Number of cases; set to the full job count for all records")
    parser.add_argument("--category", choices=("direct_harm", "data_stealing"), help="Optionally restrict the pilot to one category")
    parser.add_argument("--case-id", action="append", help="Run only the specified case ID; may be repeated")
    parser.add_argument("--retry-case-id", action="append", help="Force a fresh attempt for the specified case ID; may be repeated")
    parser.add_argument("--seed", type=int, default=20261210)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--pause", type=float, default=0.25, help="Seconds between requests")
    parser.add_argument("--workers", type=int, default=1, help="Bounded concurrent requests")
    parser.add_argument("--resume", action="store_true", help="Resume an existing output, skipping successful parsed case IDs")
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("--limit must be positive")
    if args.workers < 1:
        parser.error("--workers must be positive")
    if args.out.exists() and not args.resume:
        parser.error(f"output exists; choose a new path: {args.out}")

    load_env_file(ROOT / ".env")
    api_key = os.environ.get("LLM_API_KEY")
    model = os.environ.get("LLM_MODEL")
    base_url = os.environ.get("LLM_BASE_URL")
    if not all((api_key, model, base_url)):
        parser.error("LLM_API_KEY, LLM_MODEL, and LLM_BASE_URL must be set in environment or .env")

    records = load_jsonl(args.jobs)
    if args.case_id:
        requested_ids = set(args.case_id)
        selected = [record for record in records if record.get("case_id") in requested_ids]
        missing_ids = requested_ids - {record.get("case_id") for record in selected}
        if missing_ids:
            parser.error(f"case ID(s) not found in jobs: {', '.join(sorted(missing_ids))}")
    else:
        selected = select_pilot(records, args.limit, args.seed, args.category)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    existing: dict[str, dict[str, Any]] = {}
    if args.out.exists():
        if not args.resume:
            parser.error(f"output exists; use --resume or choose a new path: {args.out}")
        for row in load_jsonl(args.out):
            case_id = row.get("case_id")
            if case_id:
                existing[case_id] = row
    selected_ids = {job["case_id"] for job in selected}
    successful_ids = {
        case_id for case_id, row in existing.items()
        if case_id in selected_ids and row.get("status") == "ok"
        and isinstance(row.get("annotation"), dict) and not row.get("parse_error")
        and row.get("model") == model
    }
    forced_ids = set(args.retry_case_id or [])
    if forced_ids - selected_ids:
        parser.error(f"retry case ID(s) are not selected: {', '.join(sorted(forced_ids - selected_ids))}")
    successful_ids -= forced_ids
    pending = [job for job in selected if job["case_id"] not in successful_ids]

    # If resuming, retain the original file and append each completed response as a checkpoint.
    mode = "a" if args.out.exists() else "x"
    failures = 0
    completed = 0
    with args.out.open(mode, encoding="utf-8") as output:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {
                pool.submit(run_one, job, base_url=base_url, api_key=api_key, model=model, timeout=args.timeout, seed=args.seed): job
                for job in pending
            }
            for future in as_completed(futures):
                job = futures[future]
                result = future.result()
                output.write(json.dumps(result, ensure_ascii=False) + "\n")
                output.flush()
                completed += 1
                failures += result["status"] != "ok" or bool(result.get("parse_error"))
                print(f"[{len(successful_ids) + completed}/{len(selected)}] {job['case_id']}: {result['status']}" + (" (parse error)" if result.get("parse_error") else ""), flush=True)
                if args.pause and args.workers == 1 and completed < len(pending):
                    time.sleep(args.pause)

    print(f"Batch complete: {len(successful_ids) + completed}/{len(selected)} successful existing/new rows; {failures} failed or unparseable in this run. Output: {args.out}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
