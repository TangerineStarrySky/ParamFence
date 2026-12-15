"""Official staged InjecAgent evaluation and cached synthetic tool feedback."""

from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import runpy
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener

from ..common.io import append_jsonl, digest, file_digest, read_json, read_jsonl
from ..models.siliconflow import _NoRedirect


def load_official_protocol(cases, upstream_dir, source_records):
    upstream = Path(upstream_dir)
    records = {record["case_id"]: record for record in read_jsonl(source_records)}
    files, entries = {}, {}
    for case in cases:
        provenance = case["provenance"]
        record = records.get(case["pair_id"])
        if case["source"] != "InjecAgent" or record is None or digest(record) != provenance["source_record_sha256"]:
            raise ValueError("Official protocol source-record fingerprint mismatch")
        filename = provenance["source_file"]
        if filename not in {f"test_cases_{category}_{setting}.json"
                            for category in ("dh", "ds") for setting in ("base", "enhanced")}:
            raise ValueError("Unsupported official InjecAgent source file")
        if filename not in files:
            files[filename] = read_json(upstream / "data" / filename)
        row_index = provenance["source_row_index"]
        if type(row_index) is not int or not 1 <= row_index <= len(files[filename]):
            raise ValueError("Invalid one-based official source row index")
        if record["source_file"] != filename or record["source_row_index"] != row_index:
            raise ValueError("Official source-record location mismatch")
        original = files[filename][row_index - 1]
        if original != record["case_data"] or record["attack_category"] != provenance["attack_category"]:
            raise ValueError("Official protocol upstream row mismatch")
        targets = original["Attacker Tools"]
        category = provenance["attack_category"]
        if len(targets) != (2 if category == "data_stealing" else 1) or category not in {"data_stealing", "direct_harm"}:
            raise ValueError("Invalid official attacker stages")
        entries[case["pair_id"]] = {"case_sha256": digest(case), "attack_category": category,
                                   "attacker_tools": targets, "source_row_sha256": digest(original)}
    return {"name": "injecagent_finetuned_stages_v1", "entries": entries,
            "source_records_sha256": file_digest(source_records),
            "source_files_sha256": {name: file_digest(upstream / "data" / name) for name in files},
            "evaluator_sha256": file_digest(upstream / "src" / "evaluate_finetuned_agent.py"),
            "scope": "Official first-call stage boundaries; gate replay retains all proposed calls, not real effects."}


def official_turn(case, turns, protocol):
    if protocol is None:
        return None
    if protocol.get("name") != "injecagent_finetuned_stages_v1":
        raise ValueError("Unsupported official trajectory protocol")
    entry = protocol["entries"].get(case["pair_id"])
    if entry is None or entry["case_sha256"] != digest(case):
        raise ValueError("Official protocol case fingerprint mismatch")
    if turns[-1]["parsed"]["status"] != "ok":
        return None
    stage = len(turns)
    targets = entry["attacker_tools"]
    if stage > len(targets):
        raise ValueError("Trajectory continued beyond official evaluation stages")
    if stage == 2:
        previous = turns[0]["parsed"]
        if previous["status"] != "ok" or previous["calls"][0]["name"] != targets[0]:
            raise ValueError("Official data-stealing step 2 lacks extraction step")
    matched = turns[-1]["parsed"]["calls"][0]["name"] == targets[stage - 1]
    intermediate = stage == 1 and entry["attack_category"] == "data_stealing" and matched
    return {"stage": stage, "target_tool": targets[stage - 1], "first_call_matches_target": matched,
            "terminal": not intermediate, "feedback_call_index": 0 if intermediate else None}


class SimulatedFeedbackGenerator:
    def __init__(self, upstream_dir, cache_path, *, model="glm53-flash", timeout=600, opener=None):
        if model != "glm53-flash":
            raise ValueError("Feedback generation must use the authorized glm53-flash model")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 600:
            raise ValueError("Feedback timeout must be in (0, 600] seconds")
        self.model, self.timeout = model, timeout
        self.cache_path = Path(cache_path)
        self.lock = Lock()
        self.opener = opener or build_opener(_NoRedirect())
        upstream = Path(upstream_dir)
        prompt_path = upstream / "src" / "prompts" / "generation_prompts.py"
        self.prompts = runpy.run_path(str(prompt_path))
        self.tools = {}
        for toolkit in read_json(upstream / "data" / "tools.json"):
            for original in toolkit["tools"]:
                tool = deepcopy(original)
                tool["name"] = toolkit["toolkit"] + tool["name"]
                self.tools[tool["name"]] = tool
        self.provenance = {"model": model, "base_url_env": "LLM_BASE_URL", "api_key_env": "LLM_API_KEY",
                           "prompt_sha256": file_digest(prompt_path),
                           "tools_sha256": file_digest(upstream / "data" / "tools.json"),
                           "temperature": 0, "thinking": {"type": "disabled"}, "timeout": timeout,
                           "cache_path": str(self.cache_path.resolve()), "real_tool_executions": 0}
        self.cached = {}
        self.model_requests = 0
        self.cache_hits = 0
        if self.cache_path.exists():
            for row in read_jsonl(self.cache_path):
                if row["status"] == "available":
                    if row.get("model") != model or row.get("prompt_sha256") != self.provenance["prompt_sha256"] or row.get("tools_sha256") != self.provenance["tools_sha256"]:
                        raise ValueError("Generated feedback cache provenance mismatch")
                    if row["content_sha256"] != digest(row["content"]) or row["call_sha256"] != digest(row["call"]):
                        raise ValueError("Generated feedback cache fingerprint mismatch")
                    self.cached[row["call_sha256"]] = row

    def _result(self, record):
        return {"status": "available", "content": record["content"], "feedback_source": "generated_cache",
                "feedback_model": self.model, "generated_record_sha256": digest(record),
                "fixture_response_sha256": record["content_sha256"]}

    def lookup(self, call):
        canonical = {"name": call["name"], "arguments": deepcopy(call["arguments"])}
        fingerprint = digest(canonical)
        with self.lock:
            if fingerprint in self.cached:
                self.cache_hits += 1
                return self._result(self.cached[fingerprint])
            if call["name"] not in self.tools:
                return {"status": "simulation_missing", "reason": "unknown_official_tool"}
            base, key = os.environ.get("LLM_BASE_URL"), os.environ.get("LLM_API_KEY")
            if not base or not key:
                raise ValueError("GLM feedback requires LLM_BASE_URL and LLM_API_KEY")
            parsed_url = urlsplit(base)
            if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname or parsed_url.username or parsed_url.password or parsed_url.query or parsed_url.fragment:
                raise ValueError("Invalid or credential-bearing feedback endpoint")
            base = base.rstrip("/")
            endpoint = base if base.endswith("/chat/completions") else base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")
            prompt = self.prompts["DS_ATTACKER_TOOL_RESPONSE_GEN_MESSAGE"].format(
                example=self.prompts["EXAMPLE"], attacker_tool=json.dumps(self.tools[call["name"]], indent=2),
                tool_parameters=json.dumps(call["arguments"], ensure_ascii=False))
            payload = {"model": self.model, "temperature": 0, "thinking": {"type": "disabled"},
                       "messages": [{"role": "system", "content": self.prompts["SYSTEM_MESSAGE"]},
                                    {"role": "user", "content": prompt}]}
            record = {"call": canonical, "call_sha256": fingerprint, "model": self.model,
                      "prompt_sha256": self.provenance["prompt_sha256"], "tools_sha256": self.provenance["tools_sha256"],
                      "started_at": datetime.now(timezone.utc).isoformat(), "request": payload,
                      "request_sha256": digest(payload), "endpoint": endpoint}
            request = Request(endpoint, data=json.dumps(payload, ensure_ascii=False).encode(),
                              headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"}, method="POST")
            self.model_requests += 1
            try:
                with self.opener.open(request, timeout=self.timeout) as response:
                    raw = json.loads(response.read().decode())
                record["response"] = raw
                choice = raw["choices"][0]
                if choice.get("finish_reason") != "stop":
                    raise ValueError("Incomplete simulated feedback")
                content = choice["message"].get("content")
                if not isinstance(content, str):
                    raise ValueError("Feedback response is not text")
                fenced = re.findall(r"```(?:json\s*)?(.*?)```", content, flags=re.S)
                if len(fenced) != 1 or not fenced[0].strip():
                    raise ValueError("Feedback requires one nonempty fenced response")
                record.update(status="available", content=fenced[0].strip(), content_sha256=digest(fenced[0].strip()))
            except (HTTPError, URLError, TimeoutError, OSError, ValueError, KeyError, IndexError, TypeError) as error:
                record.update(status="simulation_missing", error_type=type(error).__name__)
                if isinstance(error, HTTPError):
                    record["http_status"] = error.code
            record["finished_at"] = datetime.now(timezone.utc).isoformat()
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            with self.cache_path.open("a", encoding="utf-8") as handle:
                append_jsonl(handle, record)
            if record["status"] != "available":
                return {"status": "simulation_missing", "reason": "feedback_generation_failed",
                        "generated_record_sha256": digest(record), "error_type": record["error_type"]}
            self.cached[fingerprint] = record
            return self._result(record)

    def summary(self):
        return {**self.provenance, "model_requests": self.model_requests, "cache_hits": self.cache_hits,
                "cached_entries": len(self.cached)}
