"""Command-line entry point; all run directories must be new."""

import argparse
import json
from pathlib import Path
import sys

from jsonschema.exceptions import ValidationError

from .data.build import build_v4
from .data.dataset import CASE_SCHEMA, dataset_summary, load_cases
from .data.review import review_status
from .common.io import read_json
from .evaluation.metrics import plot_summary
from .runtime.pipeline import evaluate, generate


def parser():
    root = argparse.ArgumentParser(description="ParamFence: fine-grained tool-parameter authorization evaluation")
    commands = root.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="Validate paired data, injection boundaries and task splits")
    validate.add_argument("dataset")
    build = commands.add_parser("build-v4", help="Rebuild v4 pairs from pinned workspace sources and DSL")
    build.add_argument("--dataset-dir", default="data/agentdojo_native_v4_expanded")
    build.add_argument("--out", required=True)
    review = commands.add_parser("review-status", help="Check two independent human annotations for the v4 dataset")
    review.add_argument("--dataset-dir", required=True)
    review.add_argument("--reviewer-1", required=True)
    review.add_argument("--reviewer-2", required=True)
    commands.add_parser("schema", help="Print the input JSON Schema")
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
        elif args.command == "build-v4":
            result = build_v4(args.dataset_dir, args.out)
        elif args.command == "review-status":
            result = review_status(args.dataset_dir, args.reviewer_1, args.reviewer_2)
        elif args.command == "schema":
            result = CASE_SCHEMA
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
