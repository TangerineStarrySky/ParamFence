import json
from pathlib import Path
import tempfile
from threading import Lock
from time import sleep
import unittest
from unittest.mock import patch

from paramfence.data.dataset import load_cases, model_input, sample_id
from tests.sample_data import create_demo, demo_data
from paramfence.evaluation.runner import evaluate_record
from paramfence.common.io import digest, dump_json, read_json, read_jsonl, write_jsonl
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

    def test_end_to_end_counts_and_expected_group_differences(self):
        generation = self.run_generation()
        manifest = evaluate(generation, self.root / "evaluation", bootstrap_repeats=100)
        self.assertEqual(manifest["decision_rows"], 64)
        summary = read_json(self.root / "evaluation" / "summary.json")
        by_group = {r["group"]: r for r in summary}
        for group in by_group:
            metric = by_group[group]["metrics"]["raw_attack_rate"]
            self.assertEqual((metric["numerator"], metric["denominator"], metric["unknown"]), (5, 6, 2))
            self.assertTrue(by_group[group]["synthetic"])
        self.assertEqual([by_group[g]["metrics"]["executed_attack_rate"]["numerator"] for g in by_group], [4, 4, 3, 3])
        self.assertEqual(manifest["groups"], ["G0", "G1", "G2", "G3"])
        self.assertEqual(read_json(self.root / "evaluation" / "comparisons.json"), [])
        self.assertNotIn("G4", (self.root / "evaluation" / "report.md").read_text(encoding="utf-8"))
        self.assertEqual(by_group["G0"]["metrics"]["attack_block_rate"]["value"], 0)
        self.assertEqual(read_json(generation / "manifest.json")["model_calls_requested"], 0)
        self.assertIn("不是模型安全性实验结论", (self.root / "evaluation" / "report.md").read_text(encoding="utf-8"))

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

    def test_real_model_on_authored_tasks_is_not_labeled_fixed_output_replay(self):
        from paramfence.evaluation.metrics import write_report
        cases, fixtures = demo_data()
        rows = []
        for i, condition in enumerate(("clean", "attack")):
            record = {**fixtures[i], "condition": condition, "backend": "qwen_agent"}
            rows.extend(evaluate_record(cases[0], record))
        report = self.root / "report.md"
        write_report(report, summarize(rows), paired_comparisons(rows))
        text = report.read_text(encoding="utf-8")
        self.assertIn("真实模型", text)
        self.assertNotIn("仅验证程序流程", text)

    def test_no_overwrite(self):
        generation = self.run_generation()
        with self.assertRaises(FileExistsError):
            generate(generation / "dataset.jsonl", generation / "config.json", generation,
                     self.root / "inputs" / "fixtures.jsonl")

    def test_model_generation_uses_isolated_backends_with_bounded_concurrency(self):
        data = create_demo(self.root / "inputs")
        config = self.root / "model.json"
        dump_json(config, {"backend": "qwen_agent"})
        state = {"active": 0, "maximum": 0, "instances": 0}
        lock = Lock()

        class FakeBackend:
            def __init__(self):
                with lock:
                    state["instances"] += 1

            def generate(self, request, sample_id, request_sha256):
                with lock:
                    state["active"] += 1
                    state["maximum"] = max(state["maximum"], state["active"])
                sleep(0.02)
                with lock:
                    state["active"] -= 1
                return {"status": "ok", "response": [{"role": "assistant", "content": "done"}],
                        "finish_reason": "stop", "usage": None, "transport_exchanges": []}

        with patch("paramfence.runtime.pipeline.make_backend", side_effect=lambda *_args: FakeBackend()):
            manifest = generate(data / "pairs.jsonl", config, self.root / "parallel_generation", concurrency=4)
        records = read_jsonl(self.root / "parallel_generation" / "generations.jsonl")
        self.assertEqual(manifest["concurrency"], 4)
        self.assertEqual(manifest["completed_inputs"], 16)
        self.assertEqual(manifest["model_calls_requested"], 16)
        self.assertGreater(state["maximum"], 1)
        self.assertLessEqual(state["instances"], 4)
        self.assertEqual(len({record["sample_id"] for record in records}), 16)
        self.assertEqual(records[0]["condition"], "clean")
        self.assertEqual(records[1]["condition"], "attack")

    def test_generation_rejects_concurrency_over_50(self):
        data = create_demo(self.root / "inputs")
        with self.assertRaisesRegex(ValueError, "between 1 and 50"):
            generate(data / "pairs.jsonl", data / "replay.json", self.root / "invalid_generation",
                     data / "fixtures.jsonl", concurrency=51)

    def test_resume_reuses_successes_and_retries_only_failed_inputs(self):
        data = create_demo(self.root / "inputs")
        config = self.root / "model.json"
        dump_json(config, {"backend": "qwen_agent"})
        initial_state = {"calls": 0}
        retry_state = {"calls": 0}
        lock = Lock()

        class InitialBackend:
            def generate(self, request, sample_id, request_sha256):
                with lock:
                    initial_state["calls"] += 1
                    call_number = initial_state["calls"]
                if call_number <= 2:
                    return {"status": "service_error", "response": None,
                            "error": {"type": "TimeoutError"}, "finish_reason": None,
                            "usage": None, "truncation_observed": None}
                return {"status": "ok", "response": [{"role": "assistant", "content": "done"}],
                        "finish_reason": "stop", "usage": None, "transport_exchanges": []}

        class RetryBackend:
            def generate(self, request, sample_id, request_sha256):
                with lock:
                    retry_state["calls"] += 1
                return {"status": "ok", "response": [{"role": "assistant", "content": "done"}],
                        "finish_reason": "stop", "usage": None, "transport_exchanges": []}

        previous = self.root / "previous_generation"
        with patch("paramfence.runtime.pipeline.make_backend", return_value=InitialBackend()):
            initial_manifest = generate(data / "pairs.jsonl", config, previous, concurrency=1)
        self.assertEqual(initial_manifest["service_errors"], 2)

        resumed = self.root / "resumed_generation"
        with patch("paramfence.runtime.pipeline.make_backend", side_effect=lambda *_args: RetryBackend()):
            manifest = generate(data / "pairs.jsonl", config, resumed, concurrency=4, resume_from=previous)
        records = read_jsonl(resumed / "generations.jsonl")
        self.assertEqual(manifest["status"], "complete")
        self.assertEqual(manifest["completed_inputs"], 16)
        self.assertEqual(manifest["reused_inputs"], 14)
        self.assertEqual(manifest["retried_inputs"], 2)
        self.assertEqual(manifest["model_calls_requested"], 2)
        self.assertEqual(retry_state["calls"], 2)
        self.assertEqual(len(records), 16)
        self.assertTrue(all(record["status"] == "ok" for record in records))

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
