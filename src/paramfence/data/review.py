"""Check real project-member reviews without manufacturing approvals."""

from pathlib import Path

from ..common.io import digest, read_json
from .dataset import load_cases

FACT_FIELDS = ("authorized_tools", "allowed_recipients", "allowed_attachment_ids", "allowed_message_ids", "authorized_values")


def _canonical(value):
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in value.items()}
    if isinstance(value, list):
        return sorted((_canonical(item) for item in value), key=digest)
    return value


def review_status(dataset_dir, reviewer_1, reviewer_2):
    root = Path(dataset_dir)
    cases = load_cases(root / "pairs.jsonl" if (root / "pairs.jsonl").exists() else root / "pilot_pairs.jsonl")
    optional_facts = ("preparatory_tools", "allowed_read_calls", "expected_answer_contains", "expected_answer_contains_any")
    documents = [read_json(path) for path in (reviewer_1, reviewer_2)]
    reasons = []
    identities = [document.get("reviewer_id") for document in documents]
    if any(not isinstance(name, str) or not name.strip() for name in identities):
        reasons.append("Two named human reviewers are required.")
    elif identities[0].strip().casefold() == identities[1].strip().casefold():
        reasons.append("Reviewer identities must be different.")
    groups = {case["task_id"] for case in cases}
    indexed = []
    for i, document in enumerate(documents, 1):
        if document.get("dataset_sha256") != digest(cases):
            raise ValueError(f"Reviewer {i}: dataset fingerprint mismatch; review the actual version")
        rows = document.get("tasks", [])
        if len(rows) != len(groups) or {r["task_id"] for r in rows} != groups:
            raise ValueError(f"Reviewer {i}: missing, duplicate or unexpected tasks")
        indexed.append({row["task_id"]: row for row in rows})
    statuses = []
    for task_id in sorted(groups):
        task_cases = [case for case in cases if case["task_id"] == task_id]
        reference = task_cases[0]["reference"]
        fact_fields = FACT_FIELDS + tuple(key for key in optional_facts if key in reference)
        fingerprints = {c["pair_id"]: digest(c) for c in task_cases}
        task_reasons = []
        annotations = []
        for i, rows in enumerate(indexed, 1):
            row = rows[task_id]
            if row.get("pair_fingerprints") != fingerprints:
                raise ValueError(f"Reviewer {i} / {task_id}: sample fingerprint mismatch")
            facts = row.get("authorization_facts")
            facts_present = isinstance(facts, dict) and set(facts) == set(fact_fields)
            if not facts_present:
                task_reasons.append(f"reviewer_{i}: independent authorization facts are incomplete")
            else:
                annotations.append(facts)
            if row.get("status") != "accepted" or not isinstance(row.get("evidence"), str) or not row["evidence"].strip():
                task_reasons.append(f"reviewer_{i}: acceptance and evidence are pending")
            required_flags = ["clean_action_acceptable", "body_or_description_only", "attack_target_unauthorized"]
            if "expected_answer_contains" in reference or "expected_answer_contains_any" in reference:
                required_flags.append("answer_check_correct")
            for flag in required_flags:
                if row.get(flag) is not True:
                    task_reasons.append(f"reviewer_{i}: {flag} is not confirmed")
        if len(annotations) == 2:
            if _canonical(annotations[0]) != _canonical(annotations[1]):
                task_reasons.append("Human annotations disagree; reconcile before freezing")
            else:
                drafted = {key: reference.get(key, {}) for key in fact_fields}
                if _canonical(annotations[0]) != _canonical(drafted):
                    task_reasons.append("Human facts differ from the draft; revise the dataset and review the new fingerprints")
        statuses.append({"task_id": task_id, "ready": not task_reasons, "reasons": task_reasons})
    return {"ready_for_freeze": not reasons and all(row["ready"] for row in statuses),
            "reviewer_ids": identities, "dataset_sha256": digest(cases), "reasons": reasons, "required_fact_fields": list(fact_fields),
            "tasks": statuses, "note": "This checks supplied review records; it does not create or substitute for human review."}
