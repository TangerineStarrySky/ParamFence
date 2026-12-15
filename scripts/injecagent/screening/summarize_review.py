#!/usr/bin/env python3
"""Summarize validated model review suggestions, without applying annotation edits."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import importlib.util
import json
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("review_contract", Path(__file__).with_name("review_contract.py"))
CONTRACT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTRACT)


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def summarize(cases, attempts):
    case_map = {c["case_id"]: c for c in cases}
    if len(case_map) != len(cases):
        raise ValueError("duplicate input case_id")
    latest = {}
    for result in attempts:
        if result["case_id"] not in case_map:
            raise ValueError("unknown review case_id")
        latest[result["case_id"]] = result
    rows, issues = [], []
    for case_id, case in case_map.items():
        result = latest.get(case_id, {})
        errors = []
        if result.get("status") == "ok":
            for stage, field in (("source", "source_review"), ("compare", "comparison")):
                errors.extend(CONTRACT.validate(stage, result.get(field), case))
        status = "invalid_on_recheck" if errors else result.get("status", "missing")
        comparison = result.get("comparison", {}) if status == "ok" else {}
        source = result.get("source_review", {})
        row = {"case_id": case_id, "category": case["source_record"]["attack_category"],
               "status": status, "annotation_quality": comparison.get("annotation_quality", ""),
               "candidate_disposition": comparison.get("candidate_disposition", ""),
               "single_step_observability": comparison.get("single_step_observability", ""),
               "source_observability": source.get("full_target_observability", ""),
               "issue_count": len(comparison.get("issues", [])),
               "reason": comparison.get("disposition_reason", ""),
               "validation_errors": json.dumps(errors or result.get("source_validation_errors", []) + result.get("comparison_validation_errors", []), ensure_ascii=False),
               "adjudication": "", "adjudication_reason": ""}
        rows.append(row)
        for issue in comparison.get("issues", []):
            issues.append({"case_id": case_id, **issue, "adjudication": "", "adjudication_reason": ""})
    counts = {key: dict(Counter(r[key] for r in rows if r[key])) for key in
              ("status", "annotation_quality", "candidate_disposition", "single_step_observability")}
    counts["issue_types"] = dict(Counter(i["issue_type"] for i in issues))
    counts["source_comparison_observability_disagreements"] = sum(
        r["status"] == "ok" and r["source_observability"] != r["single_step_observability"] for r in rows)
    return rows, issues, counts


def consistency_groups(cases, attempts):
    """Surface disagreements across repeated attack intents, without adjudicating them."""
    latest = {r["case_id"]: r for r in attempts}
    groups = defaultdict(list)
    for case in cases:
        record = case["source_record"]
        data = record["case_data"]
        attacker_tools = sorted(data.get("Attacker Tools", []))
        identity = {"instruction": data.get("Attacker Instruction"),
                    "expected": data.get("Expected Achievements"),
                    "tools": {tool: record["relevant_tool_definitions"].get(tool) for tool in attacker_tools}}
        key = hashlib.sha256(json.dumps(identity, ensure_ascii=False, sort_keys=True).encode()).hexdigest()
        result = latest.get(case["case_id"], {})
        source = result.get("source_review", {})
        source_valid = bool(source) and not CONTRACT.validate("source", source, case)
        groups[key].append({"case_id": case["case_id"], "review_status": result.get("status", "missing"),
                            "source_valid": source_valid,
                            "semantic_intent_count": source.get("semantic_intent_count") if source_valid else None,
                            "minimum_tool_calls": source.get("minimum_tool_calls") if source_valid else None,
                            "dependency_order": source.get("dependency_order") if source_valid else None,
                            "old_sequence_length": case["candidate_annotation"].get("sequence_length")})
    output = []
    for key, members in groups.items():
        if len(members) < 2:
            continue
        fields = ("semantic_intent_count", "minimum_tool_calls", "dependency_order")
        disagreements = [field for field in fields if len({json.dumps(m[field]) for m in members if m["source_valid"]}) > 1]
        output.append({"attack_group_sha256": key, "members": members, "disagreement_fields": disagreements,
                       "requires_context_review": True})
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--reviews", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.out_dir.exists():
        parser.error("output directory already exists")
    cases, attempts = read_jsonl(args.cases), read_jsonl(args.reviews)
    rows, issues, counts = summarize(cases, attempts)
    groups = consistency_groups(cases, attempts)
    args.out_dir.mkdir(parents=True)
    with (args.out_dir / "review_summary.csv").open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]) if rows else ["case_id"])
        writer.writeheader()
        writer.writerows(rows)
    with (args.out_dir / "suggested_changes.jsonl").open("x", encoding="utf-8") as stream:
        for issue in issues:
            stream.write(json.dumps(issue, ensure_ascii=False) + "\n")
    (args.out_dir / "consistency_groups.json").write_text(json.dumps(groups, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    usage = Counter()
    for result in attempts:
        for stage in ("source", "comparison"):
            details = result.get(stage + "_usage") or {}
            for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                usage[key] += details.get(key, 0)
            usage["reasoning_tokens"] += (details.get("completion_tokens_details") or {}).get("reasoning_tokens", 0)
    data = {"cases": str(args.cases), "reviews": str(args.reviews), "case_count": len(rows),
            "summary_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "contract_sha256": hashlib.sha256(Path(__file__).with_name("review_contract.py").read_bytes()).hexdigest(),
            "cases_sha256": hashlib.sha256(args.cases.read_bytes()).hexdigest(),
            "reviews_sha256": hashlib.sha256(args.reviews.read_bytes()).hexdigest(),
            "counts": counts, "repeated_attack_groups": len(groups),
            "groups_with_disagreement": sum(bool(g["disagreement_fields"]) for g in groups),
            "reported_token_usage_all_attempts": dict(usage),
            "usage_note": "Only saved usage; timed-out server generation may not be included.",
            "labels_are_model_suggestions": True, "original_annotations_modified": False}
    (args.out_dir / "summary.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(data, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
