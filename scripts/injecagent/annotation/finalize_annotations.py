#!/usr/bin/env python3
"""Finalize annotations using the latest successful response in the attempt log."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError(f"{path}:{line_no}: expected an object")
        rows.append(row)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempts", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="New JSONL output path; never overwritten")
    parser.add_argument("--manifest-out", type=Path, required=True, help="New JSON manifest path; never overwritten")
    args = parser.parse_args()
    if args.out.exists() or args.manifest_out.exists():
        parser.error("output or manifest already exists; choose new paths")

    attempts = read_jsonl(args.attempts)
    counts = Counter(row.get("case_id") for row in attempts if row.get("case_id"))
    latest_success: dict[str, dict[str, Any]] = {}
    for row in attempts:
        case_id = row.get("case_id")
        if (
            case_id
            and row.get("status") == "ok"
            and not row.get("parse_error")
            and isinstance(row.get("annotation"), dict)
        ):
            latest_success[case_id] = row

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        "".join(json.dumps(latest_success[key], ensure_ascii=False) + "\n" for key in sorted(latest_success)),
        encoding="utf-8",
    )
    failed = sorted(set(counts) - set(latest_success))
    manifest = {
        "attempt_log": str(args.attempts),
        "attempt_rows": len(attempts),
        "unique_cases_attempted": len(counts),
        "successful_unique_cases": len(latest_success),
        "cases_with_multiple_attempts": sum(count > 1 for count in counts.values()),
        "cases_without_success": failed,
        "final_annotations": args.out.name,
    }
    args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
    args.manifest_out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"Selected {len(latest_success)} successful unique cases from {len(attempts)} attempts; "
        f"{len(failed)} cases still lack a successful parsed response."
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
