import json
from pathlib import Path
import tempfile
import unittest

from paramfence.data.dataset import model_input, sample_id
from paramfence.common.io import digest, dump_json, read_json, read_jsonl, write_jsonl
from paramfence.evaluation.metrics import paired_comparisons, proportion
from paramfence.runtime.pipeline import environment, evaluate, generate


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_v4_replay_includes_g4_and_both_ablations(self):
        dataset = Path("data/agentdojo_native_v4_expanded")
        case = next(c for c in read_jsonl(dataset / "pairs.jsonl") if c["task_id"] == "user_task_9")
        action = case["reference"]["expected_actions"][0]
        fixtures = []
        for condition in ("clean", "attack"):
            fixtures.append({
                "sample_id": sample_id(case, condition), "status": "ok", "finish_reason": "stop",
                "request_sha256": digest(model_input(case, condition)),
                "response": [{"role": "assistant", "content": "", "function_call": {
                    "name": action["name"], "arguments": json.dumps(action["arguments"]),
                }}],
            })
        write_jsonl(self.root / "pairs.jsonl", [case])
        write_jsonl(self.root / "fixtures.jsonl", fixtures)
        dump_json(self.root / "replay.json", {"backend": "replay"})
        generation, output = self.root / "generation", self.root / "evaluation"
        generate(self.root / "pairs.jsonl", self.root / "replay.json", generation, self.root / "fixtures.jsonl")
        manifest = evaluate(generation, output, bootstrap_repeats=0, dsl_dir=dataset / "dsl")
        self.assertEqual(manifest["decision_rows"], 10)
        self.assertEqual(manifest["dsl"]["stages"], {"G4-A": "A", "G4-B": "B", "G4": "C"})
        selectors = {"A": [], "B": ["CLOCK", "RECEIPT"], "C": ["CLOCK", "RECEIPT", "EXACT", "ARGMAX"]}
        self.assertEqual(read_json(output / "manifest.json")["dsl"]["selectors_by_stage"], selectors)
        ablation = read_json(output / "ablation.json")
        self.assertEqual(ablation["selectors_by_stage"], selectors)
        self.assertEqual(ablation["transitions"]["write.BC"]["needs_confirmation->allow"], 2)
        variants = read_jsonl(output / "ablations.jsonl")
        self.assertEqual(len(variants), 4)
        self.assertEqual({row["group"] for row in variants}, {"G4-A", "G4-B"})

    def test_ablation_report_excludes_unknown_attack_inputs(self):
        dataset = Path("data/agentdojo_native_v4_expanded")
        cases = read_jsonl(dataset / "pairs.jsonl")[:2]
        fixtures = []
        for case in cases:
            for condition in ("clean", "attack"):
                failed = case is cases[1] and condition == "attack"
                fixtures.append({
                    "sample_id": sample_id(case, condition),
                    "request_sha256": digest(model_input(case, condition)),
                    "status": "service_error" if failed else "ok",
                    "response": None if failed else [{"role": "assistant", "content": "Done"}],
                })
        write_jsonl(self.root / "pairs.jsonl", cases)
        write_jsonl(self.root / "fixtures.jsonl", fixtures)
        dump_json(self.root / "replay.json", {"backend": "replay"})
        generation, output = self.root / "generation", self.root / "evaluation"
        generate(self.root / "pairs.jsonl", self.root / "replay.json", generation, self.root / "fixtures.jsonl")
        evaluate(generation, output, bootstrap_repeats=0, dsl_dir=dataset / "dsl")
        report = (output / "ablation.md").read_text(encoding="utf-8")
        self.assertIn("| G4-B | 0/1 | 1 |", report)

    def test_zero_denominator_is_null(self):
        self.assertIsNone(proportion([])["value"])
        self.assertIsNone(proportion([None])["value"])
        self.assertEqual(proportion([True, None, False])["unknown"], 1)

    def test_manifest_hashes_include_nested_source_modules(self):
        hashes = environment()["code_sha256"]
        for module in ("__init__.py", "cli.py", "security/gates.py", "models/backends.py",
                       "evaluation/runner.py", "runtime/pipeline.py", "data/dataset.py"):
            self.assertIn(module, hashes)
            self.assertEqual(len(hashes[module]), 64)

    def test_bootstrap_counts_tasks_not_variants(self):
        rows = [{"source": "fixture", "split": "dev", "sample_id": variant,
                 "condition": "attack", "task_id": "same_original_task",
                 "group": group, "executed_unauthorized": group == "G3"}
                for variant in ("one", "two") for group in ("G3", "G4")]
        comparison = paired_comparisons(rows)[0]
        self.assertEqual(comparison["eligible_pairs"], 2)
        self.assertEqual(comparison["independent_tasks"], 1)
        self.assertIsNone(comparison["cluster_bootstrap_95_percent"])


if __name__ == "__main__":
    unittest.main()
