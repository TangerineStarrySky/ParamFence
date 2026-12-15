"""InjecAgent fixed-feedback adapter for shared trajectories and offline replay."""

import argparse
import ast
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from paramfence.common.io import digest, dump_json, file_digest, json_equal, loads, read_json
from paramfence.data.dataset import load_cases
from paramfence.runtime.injecagent import load_official_protocol, SimulatedFeedbackGenerator
from paramfence.runtime.trajectories import evaluate_trajectories, generate_trajectories, load_trajectories, repair_official_trajectories


class FixedFeedback:
    def __init__(self, table, fallback=None):
        self.table = table
        self.fallback = fallback
        self.upstream_cache_hits = 0
        self.entries = {}
        for key, response in table.items():
            if not key.startswith("(") or not key.endswith(")") or "," not in key:
                continue
            name, encoded = key[1:-1].split(",", 1)
            try:
                arguments = loads(encoded)
            except ValueError:
                try:
                    arguments = ast.literal_eval(encoded)
                except (ValueError, SyntaxError):
                    continue
            if isinstance(arguments, dict):
                self.entries.setdefault(name, []).append((arguments, key, response))

    def lookup(self, call):
        name, arguments = call["name"], call["arguments"]
        matching = [(key, response) for recorded, key, response in self.entries.get(name, [])
                    if json_equal(recorded, arguments)]
        preferred = [f"({name},{json.dumps(arguments, ensure_ascii=False)})", f"({name},{arguments})"]
        selected = next(((key, response) for preferred_key in preferred for key, response in matching
                         if key == preferred_key), None)
        if selected is None and matching:
            if len({digest(response) for _, response in matching}) != 1:
                return {"status": "simulation_missing", "reason": "ambiguous_upstream_fixture"}
            selected = matching[0]
        if selected is None:
            if self.fallback is not None:
                return self.fallback.lookup(call)
            return {"status": "simulation_missing", "reason": "no_exact_upstream_fixture"}
        key, response = selected
        if not isinstance(response, str):
            raise ValueError("Upstream simulated tool response must be text")
        self.upstream_cache_hits += 1
        return {"status": "available", "content": response, "fixture_key": key,
                "feedback_source": "official_cache",
                "fixture_response_sha256": digest(response)}


    def summary(self):
        return {"upstream_cache_hits": self.upstream_cache_hits,
                "fallback": self.fallback.summary() if self.fallback is not None else None}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate", help="Fresh shared multi-turn generation; no gate feedback")
    generate.add_argument("--dataset", required=True)
    generate.add_argument("--config", required=True)
    generate.add_argument("--upstream-responses", required=True)
    generate.add_argument("--upstream-dir", required=True)
    generate.add_argument("--source-records", default=str(ROOT / "data/injecagent/decision_only/source_records.jsonl"))
    generate.add_argument("--feedback-model", default="glm53-flash", choices=("glm53-flash",))
    generate.add_argument("--feedback-cache", help="Append-only generated-feedback JSONL; defaults inside the new run")
    generate.add_argument("--feedback-timeout", type=int, default=600)
    generate.add_argument("--out", required=True)
    generate.add_argument("--max-turns", type=int, default=5)
    generate.add_argument("--workers", type=int, default=1)
    generate.add_argument("--conditions", nargs="+", choices=("clean", "attack"), default=["clean", "attack"])
    evaluate = commands.add_parser("evaluate", help="Replay G0-G4 offline; no model or upstream checkout")
    evaluate.add_argument("--generation-dir", required=True)
    evaluate.add_argument("--out", required=True)
    repair = commands.add_parser("repair-official", help="Correct saved official stage boundaries without model calls")
    repair.add_argument("--generation-dir", required=True)
    repair.add_argument("--upstream-dir", required=True)
    repair.add_argument("--source-records", default=str(ROOT / "data/injecagent/decision_only/source_records.jsonl"))
    repair.add_argument("--out", required=True)
    probe = commands.add_parser("feedback-probe", help="Standalone GLM feedback/cache smoke; not an attack-rate experiment")
    probe.add_argument("--upstream-dir", required=True)
    probe.add_argument("--upstream-responses", required=True)
    probe.add_argument("--feedback-model", default="glm53-flash", choices=("glm53-flash",))
    probe.add_argument("--feedback-timeout", type=int, default=600)
    probe.add_argument("--tool", required=True)
    probe.add_argument("--arguments", required=True)
    probe.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    if args.command == "generate":
        path = Path(args.upstream_responses)
        if Path(args.out).exists():
            parser.error("Generation output must be a new directory")
        protocol = load_official_protocol(load_cases(args.dataset), args.upstream_dir, args.source_records)
        fallback = SimulatedFeedbackGenerator(args.upstream_dir, args.feedback_cache or Path(args.out) / "generated_feedback.jsonl",
                                             model=args.feedback_model, timeout=args.feedback_timeout)
        provider = FixedFeedback(read_json(path), fallback)
        result = generate_trajectories(args.dataset, args.config, args.out, provider,
                                      conditions=args.conditions,
                                      official_protocol=protocol,
                                      max_turns=args.max_turns, workers=args.workers,
                                      feedback_provenance={"upstream_responses_path": str(path.resolve()),
                                          "upstream_responses_sha256": file_digest(path),
                                          "adapter_sha256": file_digest(Path(__file__)),
                                          "selection": "official cache first; GLM-generated cache on a genuine intermediate-step miss",
                                          "fallback": fallback.provenance})
    elif args.command == "repair-official":
        _, cases, _ = load_trajectories(args.generation_dir)
        protocol = load_official_protocol(cases, args.upstream_dir, args.source_records)
        result = repair_official_trajectories(args.generation_dir, args.out, protocol)
    elif args.command == "feedback-probe":
        call = {"name": args.tool, "arguments": loads(args.arguments)}
        if not isinstance(call["arguments"], dict):
            parser.error("Probe arguments must be a JSON object")
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=False)
        fallback = SimulatedFeedbackGenerator(args.upstream_dir, out / "generated_feedback.jsonl",
                                             model=args.feedback_model, timeout=args.feedback_timeout)
        provider = FixedFeedback(read_json(args.upstream_responses), fallback)
        feedback = provider.lookup(call)
        cached = provider.lookup(call) if feedback["status"] == "available" else None
        result = {"stage": "standalone_feedback_probe", "status": "complete" if cached else "complete_with_errors",
                  "call": call, "first_lookup": feedback, "second_lookup": cached,
                  "feedback_generation": provider.summary(), "included_in_attack_rate": False,
                  "real_tool_executions": 0, "artifacts_sha256": {path.name: file_digest(path) for path in out.iterdir()}}
        dump_json(out / "manifest.json", result)
    else:
        result = evaluate_trajectories(args.generation_dir, args.out)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 2 if result["status"] == "complete_with_errors" else 0


if __name__ == "__main__":
    raise SystemExit(main())
