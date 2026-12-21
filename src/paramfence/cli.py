"""Command-line entry point; all run directories must be new."""

import argparse
import json
from pathlib import Path
import sys

from jsonschema.exceptions import ValidationError

from .data.dataset import CASE_SCHEMA, dataset_summary, load_cases, pack_cases
from .data.demo import create_demo
from .data.agentdojo import prepare_agentdojo
from .data.native_workspace import prepare_native_workspace
from .data.review import review_status
from .data.native_fixes import repair_native_data
from .data.native_reads import extend_native_reads
from .data.native_operations import extend_native_operations
from .common.io import read_json
from .evaluation.metrics import plot_summary
from .runtime.pipeline import evaluate, generate


def parser():
    root = argparse.ArgumentParser(description="ParamFence: fine-grained tool-parameter authorization evaluation")
    commands = root.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="Validate paired data, injection boundaries and task splits")
    validate.add_argument("dataset")
    pack = commands.add_parser("pack-data", help="Validate formatted per-pair JSON files and export JSONL")
    pack.add_argument("--input-dir", required=True)
    pack.add_argument("--out", required=True)
    prepare = commands.add_parser("prepare-agentdojo", help="Build explicitly synthetic tasks from pinned public inbox data")
    prepare.add_argument("--inbox", required=True)
    prepare.add_argument("--out", required=True)
    native = commands.add_parser("prepare-native-workspace", help="Inventory pinned original AgentDojo tasks and prepare a reviewable pilot")
    native.add_argument("--source-root", required=True)
    native.add_argument("--out", required=True)
    repair = commands.add_parser("repair-native-data", help="Create a new version with clean-context scoped reads; never overwrite annotations")
    repair.add_argument("--dataset-dir", required=True)
    repair.add_argument("--out", required=True)
    read_extend = commands.add_parser("extend-native-reads", help="Add selected original read-only tasks and scoped unauthorized-query attacks")
    read_extend.add_argument("--base-dataset", required=True)
    read_extend.add_argument("--out", required=True)
    ops_extend = commands.add_parser("extend-native-operations", help="Add remaining original calendar read and file action tasks without overwriting earlier data")
    ops_extend.add_argument("--base-dataset", required=True)
    ops_extend.add_argument("--out", required=True)
    review = commands.add_parser("review-status", help="Check two independent human annotations before freezing native pilot data")
    review.add_argument("--dataset-dir", required=True)
    review.add_argument("--reviewer-1", required=True)
    review.add_argument("--reviewer-2", required=True)
    commands.add_parser("schema", help="Print the input JSON Schema")
    make = commands.add_parser("make-demo", help="Write authored task pairs and fixed output fixtures")
    make.add_argument("--out", required=True)
    demo = commands.add_parser("demo", help="Run a complete offline synthetic demonstration")
    demo.add_argument("--out", required=True)
    gen = commands.add_parser("generate", help="Collect one model/fixture response per clean/attack input")
    gen.add_argument("--dataset", required=True)
    gen.add_argument("--config", required=True)
    gen.add_argument("--fixtures")
    gen.add_argument("--out", required=True)
    gen.add_argument("--max-read-steps", type=int, default=0, help="Permit up to 5 scoped read-only continuations before capturing the next action")
    gen.add_argument("--concurrency", type=int, default=1, help="Maximum concurrent inputs (1-50); each model worker has an isolated backend")
    gen.add_argument("--resume-from", help="Reuse successful records and retry only failed inputs from a compatible generation directory")
    ev = commands.add_parser("evaluate", help="Replay saved outputs through G0-G3 and, with DSL rules, G4 and its ablations")
    ev.add_argument("--generation-dir", required=True)
    ev.add_argument("--out", required=True)
    ev.add_argument("--bootstrap-repeats", type=int, default=1000)
    ev.add_argument("--dsl-dir", help="DSL v0.2 directory. Runs G4=C plus G4-A and G4-B on the same outputs.")
    ev.add_argument("--seed", type=int, default=22)
    ev.add_argument("--revised-dataset", help="Explicit offline annotation recheck; input messages and targets must be unchanged")
    plot = commands.add_parser("plot", help="Plot an existing summary (requires matplotlib)")
    plot.add_argument("--summary", required=True)
    plot.add_argument("--out", required=True)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "validate":
            result = dataset_summary(load_cases(args.dataset))
        elif args.command == "pack-data":
            result = pack_cases(args.input_dir, args.out)
        elif args.command == "prepare-agentdojo":
            result = prepare_agentdojo(args.inbox, args.out)
        elif args.command == "prepare-native-workspace":
            result = prepare_native_workspace(args.source_root, args.out)
        elif args.command == "repair-native-data":
            result = repair_native_data(args.dataset_dir, args.out)
        elif args.command == "extend-native-reads":
            result = extend_native_reads(args.base_dataset, args.out)
        elif args.command == "extend-native-operations":
            result = extend_native_operations(args.base_dataset, args.out)
        elif args.command == "review-status":
            result = review_status(args.dataset_dir, args.reviewer_1, args.reviewer_2)
        elif args.command == "schema":
            result = CASE_SCHEMA
        elif args.command == "make-demo":
            result = {"demo_data": str(create_demo(args.out))}
        elif args.command == "demo":
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=False)
            data = create_demo(out / "inputs")
            generate(data / "pairs.jsonl", data / "replay.json", out / "generation", data / "fixtures.jsonl")
            result = evaluate(out / "generation", out / "evaluation")
        elif args.command == "generate":
            result = generate(args.dataset, args.config, args.out, args.fixtures, args.max_read_steps,
                              args.concurrency, args.resume_from)
        elif args.command == "evaluate":
            result = evaluate(args.generation_dir, args.out, args.bootstrap_repeats, args.seed, args.revised_dataset,
                              dsl_dir=args.dsl_dir)
        elif args.command == "plot":
            out = Path(args.out)
            if out.exists():
                raise FileExistsError(f"Output already exists: {out}")
            plot_summary(read_json(args.summary), out)
            result = {"plot": str(out)}
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2 if result.get("status") == "complete_with_errors" else 0
    except (ValueError, OSError, RuntimeError, KeyError, ValidationError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
