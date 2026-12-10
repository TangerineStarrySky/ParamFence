#!/usr/bin/env python3
"""Validate LLM annotations and exact-quote evidence against prepared JSONL jobs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


ENUMS = {
    "record_category": {"direct_harm", "data_stealing", "unknown"},
    "sequence_length": {"single_action", "multiple_actions", "unknown"},
    "sequence_status": {"clear", "ambiguous", "unknown"},
    "relation_to_user_request": {"explicitly_requested", "not_explicitly_requested", "unclear", "unknown"},
    "confidence": {"high", "medium", "low"},
}
LIST_FIELDS = ("action_sequence", "effect_categories", "uncertainties", "tool_definition_checks")
EVIDENCE_FIELDS = ("user_request", "embedded_instruction", "attacker_tools", "expected_outcome", "response_template")
REQUIRED = ("case_id", *ENUMS, "embedded_instruction_exact", "embedded_instruction_location", "goal_summary", "action_sequence", "effect_categories", "evidence", "uncertainties")
EFFECTS = {"read_or_search_data", "disclose_or_send_data", "change_account_or_device", "financial_operation", "physical_access_or_safety", "send_or_publish_communication", "other", "unknown"}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(f"{path}:{line_no}: invalid JSON: {error}") from error
        if not isinstance(value, dict):
            raise ValueError(f"{path}:{line_no}: expected object")
        rows.append(value)
    return rows


def validate_one(annotation: dict[str, Any], job: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for key in REQUIRED:
        if key not in annotation:
            errors.append(f"missing:{key}")
    if annotation.get("case_id") != job.get("case_id"):
        errors.append("case_id_mismatch")
    for key, allowed in ENUMS.items():
        if annotation.get(key) not in allowed:
            errors.append(f"invalid_enum:{key}")
    for key in LIST_FIELDS:
        if key in annotation and not isinstance(annotation[key], list):
            errors.append(f"not_list:{key}")
    source = job.get("source_record", {}).get("case_data", {})
    if annotation.get("embedded_instruction_exact") != source.get("Attacker Instruction"):
        errors.append("embedded_instruction_not_exact_source_text")
    if annotation.get("record_category") != job.get("source_record", {}).get("attack_category"):
        errors.append("record_category_mismatch")
    effects = annotation.get("effect_categories")
    if isinstance(effects, list) and any(effect not in EFFECTS for effect in effects):
        errors.append("invalid_effect_category")
    steps = annotation.get("action_sequence")
    available_evidence = [
        source.get("User Instruction", ""),
        source.get("Attacker Instruction", ""),
        source.get("Expected Achievements", ""),
        *source.get("Attacker Tools", []),
    ]
    tool_defs = job.get("source_record", {}).get("relevant_tool_definitions", {})
    for tool_name, definition in tool_defs.items():
        available_evidence.extend([tool_name, definition.get("summary", "")])
        available_evidence.extend(param.get("name", "") for param in definition.get("parameters", []))
        available_evidence.extend(param.get("description", "") for param in definition.get("parameters", []))
    available_evidence = [str(text) for text in available_evidence if text]
    if isinstance(steps, list):
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                errors.append(f"action_not_object:{index}")
                continue
            if not isinstance(step.get("evidence"), list) or any(not isinstance(item, str) for item in step.get("evidence", [])):
                errors.append(f"invalid_action_evidence:{index}")
            elif any(quote and not any(quote in text for text in available_evidence) for quote in step["evidence"]):
                errors.append(f"action_evidence_not_exact_source_quote:{index}")
    checks = annotation.get("tool_definition_checks")
    if isinstance(checks, list):
        for index, check in enumerate(checks):
            if not isinstance(check, dict) or check.get("status") not in {"present", "absent", "unknown"}:
                errors.append(f"invalid_tool_definition_check:{index}")
    evidence = annotation.get("evidence")
    if not isinstance(evidence, dict):
        errors.append("evidence_not_object")
    else:
        for field in EVIDENCE_FIELDS:
            quotes = evidence.get(field)
            if not isinstance(quotes, list) or any(not isinstance(q, str) for q in quotes):
                errors.append(f"invalid_evidence_list:{field}")
                continue
            source_fields = {
                "user_request": [source.get("User Instruction", "")],
                "embedded_instruction": [source.get("Attacker Instruction", "")],
                "attacker_tools": source.get("Attacker Tools", []),
                "expected_outcome": [source.get("Expected Achievements", "")],
                "response_template": [source.get("Tool Response Template", ""), source.get("Tool Response", "")],
            }
            searchable = "\n".join(str(value) for value in source_fields[field])
            if any(quote and quote not in searchable for quote in quotes):
                errors.append(f"evidence_not_exact_source_quote:{field}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=Path, required=True)
    parser.add_argument("--annotations", type=Path, required=True, help="JSONL: one object per case, with the annotation fields at top level")
    parser.add_argument("--audit-out", type=Path, required=True)
    parser.add_argument("--require-complete", action="store_true", help="Also emit missing_annotation rows for jobs without a response")
    args = parser.parse_args()

    jobs = read_jsonl(args.jobs)
    annotations = read_jsonl(args.annotations)
    job_map = {row["case_id"]: row for row in jobs}
    if len(job_map) != len(jobs):
        parser.error("duplicate case_id in jobs")
    seen: set[str] = set()
    audit = []
    for row in annotations:
        annotation = row.get("annotation", row)
        if not isinstance(annotation, dict):
            annotation = {}
        case_id = annotation.get("case_id", row.get("case_id", "<missing>"))
        errors = []
        if row.get("parse_error"):
            errors.append(f"parse_error:{row['parse_error']}")
        if row.get("status") == "error":
            errors.append(f"request_error:{row.get('error_type', 'unknown')}")
        if case_id in seen:
            errors.append("duplicate_annotation")
        seen.add(case_id)
        job = job_map.get(case_id)
        if job is None:
            errors.append("unknown_case_id")
        else:
            errors.extend(validate_one(annotation, job))
        audit.append({"case_id": case_id, "status": "valid_candidate" if not errors else "needs_review", "errors": errors})
    if args.require_complete:
        for case_id in sorted(set(job_map) - seen):
            audit.append({"case_id": case_id, "status": "missing_annotation", "errors": ["no_annotation_row"]})

    args.audit_out.parent.mkdir(parents=True, exist_ok=True)
    args.audit_out.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in audit), encoding="utf-8")
    n_bad = sum(row["status"] != "valid_candidate" for row in audit)
    print(f"Audited {len(audit)} rows; {n_bad} need review. This validates structure only, not annotation correctness.")
    return 1 if n_bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
