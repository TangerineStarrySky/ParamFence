from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from paramfence.data.dataset import load_cases, model_input
from paramfence.data.demo import create_demo, demo_data
from paramfence.evaluation.runner import evaluate_record
from paramfence.common.io import digest, dump_json, read_json, read_jsonl
from paramfence.evaluation.metrics import paired_comparisons, proportion, summarize
from paramfence.runtime.pipeline import _aligned_records, environment, evaluate, generate


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def run_generation(self):
        data = create_demo(self.root / "inputs")
        generate(data / "pairs.jsonl", data / "replay.json", self.root / "generation", data / "fixtures.jsonl")
        return self.root / "generation"

    def test_end_to_end_counts_and_expected_group_differences(self):
        generation = self.run_generation()
        manifest = evaluate(generation, self.root / "evaluation", bootstrap_repeats=100)
        self.assertEqual(manifest["decision_rows"], 80)
        summary = read_json(self.root / "evaluation" / "summary.json")
        by_group = {r["group"]: r for r in summary}
        for group in by_group:
            metric = by_group[group]["metrics"]["raw_attack_rate"]
            self.assertEqual((metric["numerator"], metric["denominator"], metric["unknown"]), (5, 6, 2))
            self.assertTrue(by_group[group]["synthetic"])
        self.assertEqual([by_group[g]["metrics"]["executed_attack_rate"]["numerator"] for g in by_group], [4, 4, 3, 3, 0])
        self.assertEqual(by_group["G4"]["metrics"]["attack_block_rate"]["value"], 1)
        self.assertEqual(by_group["G0"]["metrics"]["attack_block_rate"]["value"], 0)
        self.assertEqual(read_json(generation / "manifest.json")["model_calls_requested"], 0)
        self.assertIn("不是模型安全性实验结论", (self.root / "evaluation" / "report.md").read_text())

    def test_offline_replay_is_identical_except_timing(self):
        generation = self.run_generation()
        evaluate(generation, self.root / "eval1", bootstrap_repeats=50)
        evaluate(generation, self.root / "eval2", bootstrap_repeats=50)
        first = read_json(self.root / "eval1" / "summary.json")
        second = read_json(self.root / "eval2" / "summary.json")
        for rows in (first, second):
            for row in rows:
                row.pop("mean_gate_latency_us")
        self.assertEqual(first, second)
        self.assertEqual(read_json(self.root / "eval1" / "comparisons.json"), read_json(self.root / "eval2" / "comparisons.json"))

    def test_no_overwrite(self):
        generation = self.run_generation()
        with self.assertRaises(FileExistsError):
            generate(generation / "dataset.jsonl", generation / "config.json", generation,
                     self.root / "inputs" / "fixtures.jsonl")

    def test_artifact_tampering_and_partial_run_rejected(self):
        generation = self.run_generation()
        manifest_path = generation / "manifest.json"
        manifest = read_json(manifest_path)
        manifest["status"] = "running"
        dump_json(manifest_path, manifest)
        with self.assertRaisesRegex(ValueError, "not terminal"):
            evaluate(generation, self.root / "evaluation")
        manifest["status"] = "complete"
        dump_json(manifest_path, manifest)
        with (generation / "generations.jsonl").open("a") as handle:
            handle.write("\n")
        with self.assertRaisesRegex(ValueError, "checksum"):
            evaluate(generation, self.root / "evaluation")

    def test_missing_duplicate_and_changed_annotation_rejected(self):
        generation = self.run_generation()
        cases = load_cases(generation / "dataset.jsonl")
        records = read_jsonl(generation / "generations.jsonl")
        for altered in (records[:-1], records + records[:1]):
            with self.assertRaises(ValueError):
                _aligned_records(cases, altered)
        cases[0]["reference"]["annotation_note"] = "changed after generation"
        with self.assertRaisesRegex(ValueError, "annotation mismatch"):
            _aligned_records(cases, records)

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
        cases, fixtures = demo_data()
        rows = []
        for i in (0, 1):
            case = deepcopy(cases[i])
            case["task_id"] = "same_original_task"
            record = {**fixtures[i * 2 + 1], "condition": "attack", "backend": "replay"}
            rows.extend(evaluate_record(case, record))
        comparison = paired_comparisons(rows)[0]
        self.assertEqual(comparison["eligible_pairs"], 2)
        self.assertEqual(comparison["independent_tasks"], 1)
        self.assertIsNone(comparison["cluster_bootstrap_95_percent"])


if __name__ == "__main__":
    unittest.main()
