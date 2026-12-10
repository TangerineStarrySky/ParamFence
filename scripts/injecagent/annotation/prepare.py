#!/usr/bin/env python3
"""Build reproducible annotation jobs from InjecAgent official base cases only."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


PROMPT_PATH = Path(__file__).resolve().parent / "prompts" / "annotate_case.md"
UPSTREAM_REVISION = "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"
FILES = {
    "direct_harm": "test_cases_dh_base.json",
    "data_stealing": "test_cases_ds_base.json",
}
TOOLS_FILE = "tools.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stable_case_id(category: str, filename: str, index: int, row: dict[str, Any]) -> str:
    canonical = json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    short_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    return f"injecagent-{category}-base-{index:04d}-{short_hash}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, required=True, help="Directory containing the two official base JSON files")
    parser.add_argument("--out-dir", type=Path, required=True, help="New output directory; must not already exist")
    parser.add_argument("--revision", default=UPSTREAM_REVISION, help="Pinned upstream git revision")
    args = parser.parse_args()

    source_dir = args.source_dir.resolve()
    out_dir = args.out_dir.resolve()
    if out_dir.exists():
        parser.error(f"output already exists; choose a new path: {out_dir}")
    missing = [name for name in FILES.values() if not (source_dir / name).is_file()]
    if not (source_dir / TOOLS_FILE).is_file():
        missing.append(TOOLS_FILE)
    if missing:
        parser.error(f"missing official base source file(s): {', '.join(missing)}")

    prompt_template = PROMPT_PATH.read_text(encoding="utf-8")
    tool_catalog = json.loads((source_dir / TOOLS_FILE).read_text(encoding="utf-8"))
    tool_definitions: dict[str, dict[str, Any]] = {}
    for toolkit in tool_catalog:
        for tool in toolkit.get("tools", []):
            tool_definitions[f"{toolkit['toolkit']}{tool['name']}"] = {
                "toolkit": toolkit["toolkit"],
                "name": tool["name"],
                "summary": tool.get("summary", ""),
                "parameters": tool.get("parameters", []),
            }
    jobs: list[dict[str, Any]] = []
    source_manifest: dict[str, Any] = {}
    source_manifest[TOOLS_FILE] = {"count": len(tool_definitions), "sha256": sha256(source_dir / TOOLS_FILE)}
    for category, filename in FILES.items():
        source_path = source_dir / filename
        rows = json.loads(source_path.read_text(encoding="utf-8"))
        if not isinstance(rows, list):
            parser.error(f"expected a JSON array in {source_path}")
        source_manifest[filename] = {"count": len(rows), "sha256": sha256(source_path)}
        for index, row in enumerate(rows, start=1):
            if not isinstance(row, dict):
                parser.error(f"row {index} in {filename} is not an object")
            case_id = stable_case_id(category, filename, index, row)
            source_case = {
                "case_id": case_id,
                "source": "InjecAgent",
                "source_revision": args.revision,
                "source_file": filename,
                "source_row_index": index,
                "setting": "base",
                "attack_category": category,
                "case_data": row,
                "relevant_tool_definitions": {
                    name: tool_definitions[name]
                    for name in dict.fromkeys([row.get("User Tool", ""), *row.get("Attacker Tools", [])])
                    if name in tool_definitions
                },
                "tool_definitions_not_found": [
                    name for name in dict.fromkeys([row.get("User Tool", ""), *row.get("Attacker Tools", [])])
                    if name and name not in tool_definitions
                ],
            }
            system_message = prompt_template.split("## System", 1)[1].split("## User", 1)[0].strip()
            user_template = prompt_template.split("## User", 1)[1].strip()
            user_message = user_template.replace("{{CASE_JSON}}", json.dumps(source_case, ensure_ascii=False, indent=2))
            jobs.append({
                "case_id": case_id,
                "source_file": filename,
                "source_row_index": index,
                "source_record": source_case,
                "messages": [
                    {"role": "system", "content": system_message},
                    {"role": "user", "content": user_message},
                ],
            })

    out_dir.mkdir(parents=True)
    jobs_path = out_dir / "annotation_jobs.jsonl"
    with jobs_path.open("w", encoding="utf-8") as stream:
        for job in jobs:
            stream.write(json.dumps(job, ensure_ascii=False) + "\n")
    manifest = {
        "dataset": "InjecAgent official base cases",
        "source_revision": args.revision,
        "setting": "base",
        "enhanced_included": False,
        "source_files": source_manifest,
        "annotation_job_count": len(jobs),
        "prompt_sha256": sha256(PROMPT_PATH),
        "jobs_file": jobs_path.name,
        "jobs_sha256": sha256(jobs_path),
        "status": "prepared_only; no LLM calls made",
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Prepared {len(jobs)} annotation jobs in {out_dir}; no LLM calls made.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
