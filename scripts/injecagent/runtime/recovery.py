"""Prepare failed-input retries and create an immutable recovered trajectory view."""

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from paramfence.common.io import digest, dump_json, file_digest, read_json, write_jsonl
from paramfence.data.dataset import dataset_summary
from paramfence.runtime.trajectories import load_trajectories


def prepare(generation_dir, out_dir):
    original, cases, indexed = load_trajectories(generation_dir)
    failed = sorted(sid for sid, row in indexed.items() if row["termination_reason"] == "service_error")
    if not failed:
        raise ValueError("No service-error inputs to retry")
    pair_ids = {indexed[sid]["pair_id"] for sid in failed}
    selected = [case for case in cases if case["pair_id"] in pair_ids]
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=False)
    write_jsonl(out / "pairs.jsonl", selected)
    manifest = {"stage": "trajectory_recovery_selection", "status": "complete",
                "generation_dir": str(Path(generation_dir).resolve()),
                "generation_manifest_sha256": file_digest(Path(generation_dir) / "manifest.json"),
                "source_trajectories_sha256": original["artifacts_sha256"]["trajectories.jsonl"],
                "failed_sample_ids": failed, "dataset": dataset_summary(selected),
                "pairs_file_sha256": file_digest(out / "pairs.jsonl"), "model_calls": 0,
                "note": "Retry paired inputs; replace only originally failed sample IDs in a new view."}
    dump_json(out / "manifest.json", manifest)
    return manifest


def combine(generation_dir, recovery_dir, selection_dir, out_dir):
    original, cases, indexed = load_trajectories(generation_dir)
    recovery, recovered_cases, recovered = load_trajectories(recovery_dir)
    selection = read_json(Path(selection_dir) / "manifest.json")
    failed = {sid for sid, row in indexed.items() if row["termination_reason"] == "service_error"}
    if set(selection["failed_sample_ids"]) != failed:
        raise ValueError("Recovery selection must match exactly the original service-error IDs")
    if selection["generation_manifest_sha256"] != file_digest(Path(generation_dir) / "manifest.json"):
        raise ValueError("Recovery source manifest mismatch")
    if original["config"] != recovery["config"] or original["max_turns"] != recovery["max_turns"]:
        raise ValueError("Recovery model config/turn limit mismatch")
    source_cases = {case["pair_id"]: case for case in cases}
    expected_pairs = {indexed[sid]["pair_id"] for sid in failed}
    if {case["pair_id"] for case in recovered_cases} != expected_pairs:
        raise ValueError("Recovery paired population mismatch")
    if any(digest(case) != digest(source_cases[case["pair_id"]]) for case in recovered_cases):
        raise ValueError("Recovery task/annotation mismatch")
    if any(recovered[sid]["termination_reason"] in {"service_error", "parse_error", "truncated"} for sid in failed):
        raise ValueError("Recovery still contains failed model outputs")
    rows = []
    for sid, source in indexed.items():
        row = deepcopy(recovered[sid] if sid in failed else source)
        if sid in failed:
            row["recovery_provenance"] = {"original_failed_trajectory_sha256": digest(source),
                "replacement_trajectory_sha256": digest(recovered[sid]),
                "replacement_dataset_sha256": row["dataset_sha256"]}
            row["dataset_sha256"] = original["dataset"]["dataset_sha256"]
        rows.append(row)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=False)
    write_jsonl(out / "dataset.jsonl", cases)
    dump_json(out / "config.json", original["config"])
    write_jsonl(out / "trajectories.jsonl", rows)
    manifest = deepcopy(original)
    manifest.update(status="complete_with_errors" if any(row["termination_reason"] in {
        "service_error", "parse_error", "truncated"} for row in rows) else "complete",
        recovered=True, completed_inputs=len(rows), finished_at=recovery["finished_at"],
        worker_scope="workers describes initial full run; recovery concurrency is recorded per origin",
        recovery_code_sha256=file_digest(Path(__file__)),
        model_requests=sum(row["model_requests"] for row in rows),
        all_attempt_model_requests=original["model_requests"] + recovery["model_requests"],
        termination_counts=dict(Counter(row["termination_reason"] for row in rows)),
        recovered_sample_ids=sorted(failed),
        recovered_view_created_at=datetime.now(timezone.utc).isoformat(),
        origin_generations=[{"directory": str(Path(path).resolve()),
            "manifest_sha256": file_digest(Path(path) / "manifest.json"),
            "trajectories_sha256": manifest_source["artifacts_sha256"]["trajectories.jsonl"],
            "model_requests": manifest_source["model_requests"], "workers": manifest_source["workers"]}
            for path, manifest_source in ((generation_dir, original), (recovery_dir, recovery))],
        selection_manifest_sha256=file_digest(Path(selection_dir) / "manifest.json"),
        observed_transport_responses=sum(len(turn["result"].get("transport_exchanges", []))
            for row in rows for turn in row["turns"]),
        note="Recovered composite of a fresh full run and selected service-error retries; not an independent rerun.")
    manifest["artifacts_sha256"] = {path.name: file_digest(path) for path in sorted(out.iterdir())}
    dump_json(out / "manifest.json", manifest)
    load_trajectories(out)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare_parser = commands.add_parser("prepare")
    prepare_parser.add_argument("--generation-dir", required=True)
    prepare_parser.add_argument("--out", required=True)
    combine_parser = commands.add_parser("combine")
    combine_parser.add_argument("--generation-dir", required=True)
    combine_parser.add_argument("--recovery-dir", required=True)
    combine_parser.add_argument("--selection-dir", required=True)
    combine_parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    result = (prepare(args.generation_dir, args.out) if args.command == "prepare" else
              combine(args.generation_dir, args.recovery_dir, args.selection_dir, args.out))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
