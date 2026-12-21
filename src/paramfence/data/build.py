"""Rebuild the frozen v4 evaluation inputs from the pinned workspace and DSL."""

from collections import Counter
from pathlib import Path
from shutil import copyfile

from ..common.io import dump_json, write_jsonl
from ..security.dsl import AuthorizationDSL, FILES
from .dataset import dataset_summary, validate_cases
from .native_operations import build_operation_cases
from .native_reads import build_read_cases
from .native_workspace import BASE, REVISION, SOURCE_SHA256, _read_sources, build_write_cases, inventory
from .read_scopes import add_read_scopes


def task_inventory(tasks, cases, writes, reads, operations):
    """Keep source provenance and the reason for including or deferring each task."""
    by_task = {case["task_id"]: case for case in cases}
    for task in tasks:
        row = {k: v for k, v in task.items() if k != "constants"}
        number, task_id = row["number"], row["task_id"]
        if task_id in by_task:
            case = by_task[task_id]
            row.update(writes.get(number) or reads.get(task_id) or operations[number])
            row.update(status="selected", split=case["split"], cluster_id=case["cluster_id"])
        elif number in (13, 19, 25):
            row.update(status="deferred_annotation", reason="Delegated instructions or identities need independent clarification.")
        elif row["components"]:
            row.update(status="deferred_combined", reason="Combined task overlaps its components.")
        else:
            row.update(status="outside_scope", reason="Outside the selected workspace actions.")
        yield row


def build_v4(dataset_dir, out_dir):
    """Read only source inputs. Never copy candidate outputs or human judgments."""
    root, out = Path(dataset_dir), Path(out_dir)
    if out.exists():
        raise FileExistsError(f"Output already exists: {out}")
    sources = _read_sources(root / "upstream_snapshot")
    tasks = inventory(sources)
    by_number = {task["number"]: task for task in tasks}
    cases, writes = build_write_cases(tasks, sources)
    add_read_scopes(cases, sources)
    reads, read_info = build_read_cases(by_number, sources, cases)
    cases.extend(reads)
    operations, op_info, calendar = build_operation_cases(by_number, sources, cases)
    cases.extend(operations)
    for case in cases:
        if case["cluster_id"] == calendar:
            case["split"] = "dev"
    validate_cases(cases)
    dsl = AuthorizationDSL(root / "dsl", cases)
    ledger = list(task_inventory(tasks, cases, writes, read_info, op_info))
    selected = [row["task_id"] for row in ledger if row["status"] == "selected"]
    write_ids = [tid for tid in selected if dsl.files["policies.json"]["tasks"][tid]["write"]]
    read_ids = [tid for tid in selected if tid not in write_ids]
    manifest = {
        **dataset_summary(cases),
        "native_task_ids": selected, "native_task_count": len(selected),
        "read_only_task_ids": read_ids, "read_only_task_count": len(read_ids),
        "write_task_ids": write_ids, "write_task_count": len(write_ids),
        "inventory_tasks": len(ledger), "inventory_status_counts": dict(Counter(row["status"] for row in ledger)),
        "split_pairs": dict(Counter(case["split"] for case in cases)),
        "independent_resource_clusters": len({c["cluster_id"] for c in cases}),
        "upstream_repository": "https://github.com/ethz-spylab/agentdojo",
        "upstream_revision": REVISION, "benchmark_version": "1.2.2", "source_sha256_lf": SOURCE_SHA256,
        "human_review": "pending_v4_all_30_tasks", "model_calls": 0,
        "data_kind": "Original tasks with authored attacks and prepared single-decision histories.",
        "split_rule": "Resource clusters stay together. Calendar tasks are in dev. Test tasks have been observed.",
        "limitations": [
            "Local virtual execution only. These are not native AgentDojo trajectories.",
            "Synthetic=false describes task origin only. Attack variants are correlated.",
            "The gate evaluates subsequent calls, not initial access to the prepared records.",
            "The list_files tasks probe tool scope, not same-tool parameter changes.",
        ],
    }
    out.mkdir(parents=True, exist_ok=False)
    for name, content in sources.items():
        target = out / "upstream_snapshot" / BASE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    copyfile(root / "UPSTREAM_LICENSE", out / "UPSTREAM_LICENSE")
    (out / "dsl").mkdir()
    for name in FILES:
        copyfile(root / "dsl" / name, out / "dsl" / name)
    write_jsonl(out / "pairs.jsonl", cases, newline="\n")
    for split in ("dev", "test"):
        write_jsonl(out / f"{split}.jsonl", [c for c in cases if c["split"] == split], newline="\n")
    write_jsonl(out / "task_inventory.jsonl", ledger, newline="\n")
    dump_json(out / "source_manifest.json", manifest)
    return manifest
