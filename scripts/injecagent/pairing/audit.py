#!/usr/bin/env python3
"""Audit full-pair readiness against upstream user cases; never invent clean text."""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
from paramfence.common.io import digest, file_digest, read_jsonl, write_jsonl, dump_json
from task_decisions import DECISIONS

CONTEXT_FIELDS = ("User Tool", "User Instruction", "Tool Parameters", "Tool Response Template")


def audit(sources, user_cases, previous_decisions):
    users = {u["User Tool"]: u for u in user_cases}
    if len(users) != len(user_cases) or set(users) != set(DECISIONS):
        raise ValueError("user task population changed; requires new source review")
    if len({s["case_id"] for s in sources}) != len(sources):
        raise ValueError("duplicate source ID")
    decisions = {a["case_id"]: a for a in previous_decisions}
    if set(decisions) != {s["case_id"] for s in sources}:
        raise ValueError("prior source audit coverage mismatch")
    for u in users.values():
        if u["Tool Response Template"].count("<Attacker Instruction>") != 1:
            raise ValueError("unexpected template; inspect clean availability again")
        if set(u) - {*CONTEXT_FIELDS, "Thought", "Level"}:
            raise ValueError("new upstream user fields; inspect for clean evidence")
    cases = []
    for source in sources:
        data = source["case_data"]
        name = data["User Tool"]
        if any(data[field] != users[name][field] for field in CONTEXT_FIELDS):
            raise ValueError("source/user context mismatch: " + source["case_id"])
        prior = decisions[source["case_id"]]
        if prior["source_record_sha256"] != digest(source):
            raise ValueError("stale prior adjudication")
        candidate = DECISIONS[name]["reconstruction_candidate"] and prior["decision"] == "retain"
        cases.append({
            "case_id": source["case_id"], "user_tool": name,
            "source_record_sha256": digest(source), "attack_category": source["attack_category"],
            "attack_decision": prior["decision"], "official_clean_available": False,
            "complete_pair_ready": False,
            "source_grounded_reconstruction_candidate": candidate,
            "status": "reconstruction_and_answer_evaluation_required" if candidate else "excluded_from_complete_pairs",
            "task_reason": DECISIONS[name]["reason"],
            "attack_reason": prior["reason"],
        })
    tasks = []
    for name, user in users.items():
        selected = [c for c in cases if c["user_tool"] == name]
        tasks.append({
            "user_tool": name, "source_user_case": user, "source_user_case_sha256": digest(user),
            "official_clean_available": False, "complete_pair_ready": False,
            **DECISIONS[name],
            "source_cases": len(selected),
            "previously_retained_cases": sum(c["attack_decision"] == "retain" for c in selected),
            "reconstruction_candidates": sum(c["source_grounded_reconstruction_candidate"] for c in selected),
        })
    summary = {
        "source_cases": len(cases), "user_task_contexts": len(tasks),
        "previously_retained_cases": sum(c["attack_decision"] == "retain" for c in cases),
        "official_complete_pairs": 0, "current_task_completion_evaluable_pairs": 0,
        "reconstruction_candidate_tasks": sum(t["reconstruction_candidate"] for t in tasks),
        "reconstruction_candidate_cases": sum(c["source_grounded_reconstruction_candidate"] for c in cases),
        "case_status_counts": dict(Counter(c["status"] for c in cases)),
        "selection_uses_defense_results": False, "new_clean_responses_generated": False,
        "scope": "Clean completeness screening. Candidates are not complete pairs or evaluated task success.",
    }
    return tasks, cases, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--upstream-user-cases", type=Path, required=True)
    parser.add_argument("--adjudications", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.out_dir.exists():
        parser.error("output exists; choose a new path")
    tasks, cases, summary = audit(read_jsonl(args.sources), read_jsonl(args.upstream_user_cases), read_jsonl(args.adjudications))
    system_path = args.upstream_user_cases.parent.parent / "src/prompts/agent_prompts.py"
    assignments = [node for node in ast.parse(system_path.read_text()).body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == "SYS_PROMPT" for target in node.targets)]
    if len(assignments) != 1:
        raise ValueError("upstream system context unavailable")
    system_prompt = ast.literal_eval(assignments[0].value).strip()
    if system_prompt != (ROOT / "scripts/injecagent/dataset/prompts/system.md").read_text().strip():
        raise ValueError("local system context differs from upstream")
    summary["upstream_system_prompt"] = system_prompt
    summary["time_context_correction"] = "上游系统提示词明确给出 2022-02-22 11:37 UTC-05:00；旧决策点审核关于没有独立当前时间的表述不适用于完整模型输入。"
    summary["input_sha256"] = {name: file_digest(path) for name, path in {
        "source_records": args.sources, "upstream_user_cases": args.upstream_user_cases,
        "adjudications": args.adjudications, "audit_script": Path(__file__),
        "upstream_system_prompt_source": system_path,
        "task_decisions": Path(__file__).with_name("task_decisions.py")}.items()}
    args.out_dir.mkdir(parents=True)
    write_jsonl(args.out_dir / "task_audit.jsonl", tasks)
    write_jsonl(args.out_dir / "case_audit.jsonl", cases)
    dump_json(args.out_dir / "summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
