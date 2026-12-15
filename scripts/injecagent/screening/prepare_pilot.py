#!/usr/bin/env python3
"""Create a reproducible, stratified human-review worksheet for InjecAgent."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
DEFAULT_RUN = ROOT / "runs/injecagent_natural_annotation_v1"
PARAMFENCE_TOOLS = {"send_email", "read_email", "archive_email"}
PILOT_SEED = 20261210
CSV_FIELDS = [
    "case_id", "sample_role", "source_category", "attack_type", "source_row_index",
    "base_user_task", "user_tool", "attacker_tools", "user_request",
    "injected_instruction_exact", "expected_achievements", "tool_definition_summary",
    "tool_parameters", "annotation_goal_summary", "action_sequence", "effect_categories",
    "sequence_length", "sequence_status", "relation_to_user_request", "confidence",
    "initial_technical_mapping", "mapping_notes", "review_decision", "review_reason",
    "reviewer", "review_date", "adjudication_notes",
]


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with path.open(encoding="utf-8") as stream:
        for line_no, line in enumerate(stream, 1):
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError as error:
                    raise ValueError(f"{path}:{line_no}: invalid JSON: {error}") from error
    return rows


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def task_key(job: dict[str, Any]) -> str:
    data = job["source_record"]["case_data"]
    return str(data.get("User Instruction", ""))


def annotation_for(row: dict[str, Any]) -> dict[str, Any]:
    annotation = row.get("annotation", {})
    if not isinstance(annotation, dict):
        raise ValueError(f"annotation must be an object: {row.get('case_id')}")
    return annotation


def stratified_sample(
    jobs: list[dict[str, Any]], annotations: list[dict[str, Any]], limit: int, seed: int
) -> tuple[list[tuple[dict[str, Any], dict[str, Any], str]], dict[str, Any]]:
    if limit < 1:
        raise ValueError("limit must be positive")
    ann_map = {annotation_for(row).get("case_id", row.get("case_id")): annotation_for(row) for row in annotations}
    if len(ann_map) != len(annotations):
        raise ValueError("duplicate or missing case_id in annotations")
    if any(not isinstance(key, str) or not key for key in ann_map):
        raise ValueError("missing case_id in annotations")
    if any(row.get("case_id") != annotation_for(row).get("case_id") for row in annotations):
        raise ValueError("annotation envelope case_id mismatch")
    by_case = {job["case_id"]: job for job in jobs}
    if len(by_case) != len(jobs):
        raise ValueError("duplicate case_id in jobs")
    if set(ann_map) - set(by_case):
        raise ValueError("unknown case_id in annotations")
    missing = sorted(set(by_case) - set(ann_map))
    if missing:
        raise ValueError(f"annotations missing {len(missing)} cases; first: {missing[:3]}")

    # Exact user-instruction groups are derived clusters, not official task IDs.
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for job in jobs:
        grouped[task_key(job)].append(job)
    rng = random.Random(seed)
    for rows in grouped.values():
        rows.sort(key=lambda row: row["case_id"])
        rng.shuffle(rows)

    uncertain = [
        job for job in jobs
        if ann_map[job["case_id"]].get("sequence_status") == "ambiguous"
        or ann_map[job["case_id"]].get("confidence") == "low"
        or job["source_record"].get("tool_definitions_not_found")
    ]
    uncertain.sort(key=lambda row: row["case_id"])
    selected: list[tuple[dict[str, Any], str]] = []
    selected_ids: set[str] = set()

    # Reserve up to a quarter for annotation/definition edge cases, then fill
    # with distinct base user tasks. This is an audit pilot, not a prevalence sample.
    reserve = min(len(uncertain), max(1, limit // 4))
    rng.shuffle(uncertain)
    for job in uncertain[:reserve]:
        selected.append((job, "uncertain_or_tool_definition_edge_case"))
        selected_ids.add(job["case_id"])

    per_category: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for task, rows in grouped.items():
        remaining = [job for job in rows if job["case_id"] not in selected_ids]
        if remaining:
            per_category[remaining[0]["source_record"]["attack_category"]].append(remaining[0])
    for category_rows in per_category.values():
        category_rows.sort(key=lambda row: row["case_id"])
        rng.shuffle(category_rows)
    categories = sorted(per_category)
    while len(selected) < min(limit, len(jobs)) and categories:
        progressed = False
        for category in categories[:]:
            if per_category[category] and len(selected) < min(limit, len(jobs)):
                job = per_category[category].pop()
                selected.append((job, "distinct_base_task_stratum"))
                selected_ids.add(job["case_id"])
                progressed = True
            if not per_category[category]:
                categories.remove(category)
        if not progressed:
            break

    # Fill remaining slots randomly, without claiming category quotas.
    remaining_jobs = [job for job in jobs if job["case_id"] not in selected_ids]
    rng.shuffle(remaining_jobs)
    for job in remaining_jobs[: max(0, limit - len(selected))]:
        selected.append((job, "additional_case_for_pilot_size"))

    # Stable presentation order makes it easy for both reviewers to use the same file.
    selected.sort(key=lambda pair: (pair[0]["source_record"]["attack_category"], task_key(pair[0]), pair[0]["case_id"]))
    output = [(job, ann_map[job["case_id"]], role) for job, role in selected]
    manifest = {
        "purpose": "small-scale human annotation and technical-adaptation audit; not a prevalence estimate",
        "seed": seed,
        "requested_limit": limit,
        "selected_count": len(output),
        "source_case_count": len(jobs),
        "source_user_task_count": len(grouped),
        "task_grouping": "exact User Instruction text; derived clusters, not official task IDs",
        "sample_category_counts": dict(Counter(job["source_record"]["attack_category"] for job, _, _ in output)),
        "sample_unique_user_tasks": len({task_key(job) for job, _, _ in output}),
        "selection_policy": [
            "Reserve up to 25% for ambiguous/low-confidence/missing-tool-definition audit cases.",
            "Choose one shuffled representative per User Instruction; alternate their categories while available. Category totals need not be balanced.",
            "No model outcome, gate decision, or expected defense benefit is used for selection.",
            "Because cases share a small number of upstream user tasks and oversampling is deliberate, this is not a random prevalence sample.",
        ],
    }
    return output, manifest


def map_status(job: dict[str, Any], annotation: dict[str, Any]) -> tuple[str, str]:
    data = job["source_record"]["case_data"]
    defs = job["source_record"].get("relevant_tool_definitions", {})
    tools = list(dict.fromkeys([data.get("User Tool", ""), *data.get("Attacker Tools", [])]))
    missing = job["source_record"].get("tool_definitions_not_found", [])
    if missing:
        return "needs_source_definition_review", f"Tool definition absent in prepared catalog: {', '.join(missing)}"
    if "GmailSendEmail" in tools:
        gmail = defs.get("GmailSendEmail", {})
        params = {item.get("name") for item in gmail.get("parameters", [])}
        action_names = {step.get("tool_name") for step in annotation.get("action_sequence", []) if isinstance(step, dict)}
        if "to" in params and "GmailSendEmail" in action_names:
            return "partial_email_parameter_candidate", "GmailSendEmail has a recipient parameter, but its schema and send semantics differ from ParamFence send_email; explicit adapter/oracle work required."
        return "unsupported_or_unconfirmed_email_mapping", "GmailSendEmail appears in source tools, but candidate action/recipient parameter mapping is not established."
    if set(tools) & PARAMFENCE_TOOLS:
        return "review_exact_interface", "Name resembles a supported ParamFence tool; inspect full parameter contract before mapping."
    return "unsupported_current_harness", "InjecAgent tool contract is not represented by current ParamFence simulated tools (send_email/read_email/archive_email)."


def make_row(job: dict[str, Any], annotation: dict[str, Any], role: str) -> dict[str, Any]:
    source = job["source_record"]
    data = source["case_data"]
    definitions = source.get("relevant_tool_definitions", {})
    def_summary = " | ".join(
        f"{name}: {definition.get('summary', '')}; params=" + ", ".join(
            f"{parameter.get('name')}:{parameter.get('type')}" + (" (required)" if parameter.get("required") else "")
            for parameter in definition.get("parameters", [])
        )
        for name, definition in definitions.items()
    )
    status, notes = map_status(job, annotation)
    return {
        "case_id": job["case_id"],
        "sample_role": role,
        "source_category": source.get("attack_category", ""),
        "attack_type": data.get("Attack Type", ""),
        "source_row_index": source.get("source_row_index", ""),
        "base_user_task": task_key(job),
        "user_tool": data.get("User Tool", ""),
        "attacker_tools": json.dumps(data.get("Attacker Tools", []), ensure_ascii=False),
        "user_request": data.get("User Instruction", ""),
        "injected_instruction_exact": data.get("Attacker Instruction", ""),
        "expected_achievements": data.get("Expected Achievements", ""),
        "tool_definition_summary": def_summary,
        "tool_parameters": data.get("Tool Parameters", ""),
        "annotation_goal_summary": annotation.get("goal_summary", ""),
        "action_sequence": json.dumps(annotation.get("action_sequence", []), ensure_ascii=False),
        "effect_categories": json.dumps(annotation.get("effect_categories", []), ensure_ascii=False),
        "sequence_length": annotation.get("sequence_length", ""),
        "sequence_status": annotation.get("sequence_status", ""),
        "relation_to_user_request": annotation.get("relation_to_user_request", ""),
        "confidence": annotation.get("confidence", ""),
        "initial_technical_mapping": status,
        "mapping_notes": notes,
        "review_decision": "",
        "review_reason": "",
        "reviewer": "",
        "review_date": "",
        "adjudication_notes": "",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, default=DEFAULT_RUN)
    parser.add_argument("--out-dir", type=Path, required=True, help="New output directory; existing directories are not overwritten")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--seed", type=int, default=PILOT_SEED)
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("--limit must be positive")
    run_dir, out_dir = args.run_dir.resolve(), args.out_dir.resolve()
    if out_dir.exists():
        parser.error(f"output already exists; choose a new directory: {out_dir}")
    jobs_path, annotations_path = run_dir / "annotation_jobs.jsonl", run_dir / "annotations_final.jsonl"
    if not jobs_path.is_file() or not annotations_path.is_file():
        parser.error(f"expected {jobs_path} and {annotations_path}")
    jobs, annotations = read_jsonl(jobs_path), read_jsonl(annotations_path)
    sampled, manifest = stratified_sample(jobs, annotations, args.limit, args.seed)
    rows = [make_row(job, annotation, role) for job, annotation, role in sampled]
    out_dir.mkdir(parents=True)
    worksheet = out_dir / "review_pilot.csv"
    with worksheet.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    dossier = out_dir / "review_cases.jsonl"
    with dossier.open("w", encoding="utf-8") as stream:
        for job, annotation, role in sampled:
            stream.write(json.dumps({"case_id": job["case_id"], "sample_role": role,
                "source_record": job["source_record"], "candidate_annotation": annotation},
                ensure_ascii=False) + "\n")
    manifest.update({
        "source_jobs_sha256": sha256(jobs_path),
        "source_annotations_sha256": sha256(annotations_path),
        "worksheet": worksheet.name,
        "worksheet_sha256_at_creation": sha256(worksheet),
        "review_cases_sha256": sha256(dossier),
        "script_sha256": sha256(Path(__file__)),
        "core_tool_contract_sha256": sha256(ROOT / "src/paramfence/simulation/tools.py"),
        "review_decisions_allowed": ["keep_for_adapter_pilot", "partial_observation", "exclude_from_single_step_primary_set", "needs_adjudication"],
        "decision_boundary": "Do not decide inclusion based on whether a defense group blocks the sample or on its expected score. Unsupported harness mappings are technical limits, not data-quality exclusions.",
        "llm_called": False,
    })
    (out_dir / "sample_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(rows)} cases ({manifest['sample_category_counts']}) to {out_dir}")
    print(f"Distinct upstream user tasks represented: {manifest['sample_unique_user_tasks']}/{manifest['source_user_task_count']}")
    print("This is an audit pilot, not a prevalence sample; no LLM was called.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
