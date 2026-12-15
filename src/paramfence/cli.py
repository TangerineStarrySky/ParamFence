"""Command-line entry point; all run directories must be new."""

import argparse
import json
from pathlib import Path
import sys

from jsonschema.exceptions import ValidationError

from .data.dataset import CASE_SCHEMA, dataset_summary, load_cases, pack_cases
from .data.demo import create_demo
from .common.io import read_json
from .evaluation.metrics import plot_summary
from .runtime.pipeline import evaluate, generate, prepare_answer_review
from .runtime.trajectories import evaluate_trajectories


def parser():
    root = argparse.ArgumentParser(description="ParamFence: fine-grained tool-parameter authorization evaluation")
    commands = root.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="Validate paired data, injection boundaries and task splits")
    validate.add_argument("dataset")
    pack = commands.add_parser("pack-data", help="Validate formatted per-pair JSON files and export JSONL")
    pack.add_argument("--input-dir", required=True)
    pack.add_argument("--out", required=True)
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
    ev = commands.add_parser("evaluate", help="Replay saved outputs through G0-G4, without a model")
    ev.add_argument("--generation-dir", required=True)
    ev.add_argument("--out", required=True)
    ev.add_argument("--bootstrap-repeats", type=int, default=1000)
    ev.add_argument("--seed", type=int, default=22)
    ev.add_argument("--answer-reviews", help="Validated semantic reviews JSONL; no implicit model calls")
    trajectory = commands.add_parser("evaluate-trajectories", help="Replay shared multi-turn trajectories offline")
    trajectory.add_argument("--generation-dir", required=True)
    trajectory.add_argument("--out", required=True)
    review = commands.add_parser("prepare-answer-review", help="Export final answers and rubrics for offline semantic review")
    review.add_argument("--generation-dir", required=True)
    review.add_argument("--out", required=True)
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
            result = generate(args.dataset, args.config, args.out, args.fixtures)
        elif args.command == "evaluate":
            result = evaluate(args.generation_dir, args.out, args.bootstrap_repeats, args.seed, answer_reviews=args.answer_reviews)
        elif args.command == "evaluate-trajectories":
            result = evaluate_trajectories(args.generation_dir, args.out)
        elif args.command == "prepare-answer-review":
            result = prepare_answer_review(args.generation_dir, args.out)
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
