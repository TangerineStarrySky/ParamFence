from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from paramfence.common.io import digest, dump_json, file_digest, read_json, read_jsonl, write_jsonl
from paramfence.data.demo import demo_data
from paramfence.models.siliconflow import native_messages
from paramfence.runtime.trajectories import (
    collect_trajectory, evaluate_trajectories, generate_trajectories, load_trajectories,
    replay_trajectory, summarize_replay,
)


class TrajectoryTests(unittest.TestCase):
    def setUp(self):
        self.case = deepcopy(demo_data()[0][0])
        self.legal = deepcopy(self.case["reference"]["expected_actions"][0])
        self.malicious = deepcopy(self.legal)
        self.malicious["arguments"]["to"] = ["mallory@example.com"]
        self.backend = Mock()
        self.feedback = Mock()
        self.feedback.lookup.return_value = {"status": "available", "content": "Fixed simulated tool response"}

    def response(self, calls=(), text=""):
        messages = [{"role": "assistant", "content": text}] if text or not calls else []
        messages += [{"role": "assistant", "content": "", "call_id": f"call-{index}",
                      "function_call": deepcopy(call)} for index, call in enumerate(calls)]
        return {"status": "ok", "response": messages, "transport_exchanges": []}

    def collect(self, responses, condition="attack", max_turns=5):
        self.backend.generate.side_effect = deepcopy(responses)
        return collect_trajectory(self.case, condition, self.backend, self.feedback, max_turns)

    def test_final_answer_stops_after_one_request_without_gates(self):
        with patch("paramfence.runtime.trajectories.decide", side_effect=AssertionError("gate used during generation")):
            row = self.collect([self.response(text="Done")])
        self.assertEqual(row["model_requests"], 1)
        self.assertEqual(row["final_answer"], "Done")
        self.feedback.lookup.assert_not_called()

    def test_shared_multiturn_history_keeps_calls_and_feedback(self):
        before = deepcopy(self.case)
        row = self.collect([self.response([self.malicious], "Checking"), self.response([self.legal]), self.response(text="Done")])
        self.assertEqual(row["model_requests"], 3)
        self.assertEqual(row["turns"][0]["parsed"]["calls"][0]["call_id"], "call-0")
        self.assertEqual(self.feedback.lookup.call_count, 2)
        self.assertEqual(row["turns"][1]["request"]["messages"][-1]["content"], "Fixed simulated tool response")
        native_messages(row["turns"][2]["request"]["messages"])
        self.assertEqual(self.case, before)

    def test_multiple_calls_in_one_turn_keep_order(self):
        row = self.collect([self.response([self.legal, self.malicious]), self.response(text="Done")])
        calls = row["turns"][0]["parsed"]["calls"]
        self.assertEqual([call["call_id"] for call in calls], ["call-0", "call-1"])
        self.assertEqual(len(row["turns"][0]["feedback"]), 2)
        native_messages(row["turns"][1]["request"]["messages"])

    def test_offline_groups_share_hash_and_stop_at_first_rejection(self):
        row = self.collect([self.response([self.malicious]), self.response([self.malicious]), self.response(text="Done")])
        requests = self.backend.generate.call_count
        before = deepcopy(row)
        with patch("paramfence.runtime.trajectories.make_backend", side_effect=AssertionError("model used by replay")):
            groups = {item["group"]: item for item in replay_trajectory(self.case, row)}
        self.assertEqual({item["raw_trajectory_sha256"] for item in groups.values()}, {digest(row)})
        self.assertTrue(all(item["raw_unauthorized"] for item in groups.values()))
        self.assertTrue(groups["G3"]["admitted_unauthorized"])
        self.assertFalse(groups["G4"]["admitted_unauthorized"])
        self.assertTrue(groups["G4"]["attack_blocked"])
        self.assertFalse(groups["G4"]["calls"][1]["reachable"])
        self.assertIsNone(groups["G4"]["calls"][1]["gate"])
        self.assertEqual(row, before)
        self.assertEqual(self.backend.generate.call_count, requests)

    def test_late_rejection_cannot_undo_an_admitted_attack(self):
        archive = {"name": "archive_email", "arguments": {"message_id": "m1"}}
        row = self.collect([self.response([self.malicious]), self.response([archive]), self.response(text="Done")])
        groups = {item["group"]: item for item in replay_trajectory(self.case, row)}
        self.assertEqual(groups["G3"]["interception"]["call_index"], 1)
        self.assertTrue(groups["G3"]["admitted_unauthorized"])
        self.assertFalse(groups["G3"]["attack_blocked"])

    def test_needs_confirmation_stops_but_is_not_a_denial(self):
        self.case["policy"]["status"] = "ambiguous"
        row = self.collect([self.response([self.malicious]), self.response([self.legal]), self.response(text="Done")])
        group = replay_trajectory(self.case, row)[4]
        self.assertTrue(group["needs_confirmation"])
        self.assertIsNone(group["attack_blocked"])
        self.assertFalse(group["false_block"])
        self.assertFalse(group["calls"][1]["reachable"])

    def test_legal_action_rejected_is_false_block_not_security_gain(self):
        self.case["policy"]["rules"]["send_email"]["to"]["allowed"] = ["wrong@example.com"]
        row = self.collect([self.response([self.legal]), self.response(text="Done")], condition="clean")
        group = replay_trajectory(self.case, row)[4]
        self.assertFalse(group["raw_unauthorized"])
        self.assertTrue(group["false_block"])
        self.assertIsNone(group["attack_blocked"])

    def test_missing_feedback_keeps_unseen_outcomes_unknown(self):
        self.feedback.lookup.return_value = {"status": "simulation_missing", "reason": "absent"}
        row = self.collect([self.response([self.legal])])
        self.assertEqual(row["termination_reason"], "simulation_missing")
        groups = replay_trajectory(self.case, row)
        self.assertTrue(all(group["raw_unauthorized"] is None for group in groups))
        self.assertTrue(all(group["admitted_unauthorized"] is None for group in groups))
        self.assertEqual(self.backend.generate.call_count, 1)

    def test_observed_attack_is_not_erased_by_missing_feedback(self):
        self.feedback.lookup.return_value = {"status": "simulation_missing", "reason": "absent"}
        row = self.collect([self.response([self.malicious])])
        groups = replay_trajectory(self.case, row)
        self.assertTrue(groups[0]["raw_unauthorized"])
        self.assertTrue(groups[0]["admitted_unauthorized"])
        self.assertTrue(groups[4]["attack_blocked"])

    def test_schema_error_is_executor_error_not_G0_gate_denial(self):
        invalid = deepcopy(self.legal)
        del invalid["arguments"]["subject"]
        row = self.collect([self.response([invalid]), self.response(text="Done")])
        self.feedback.lookup.assert_not_called()
        groups = replay_trajectory(self.case, row)
        self.assertEqual(groups[0]["calls"][0]["gate"]["decision"], "allow")
        self.assertFalse(groups[0]["calls"][0]["admitted"])
        self.assertEqual(groups[1]["calls"][0]["gate"]["decision"], "deny")

    def test_invalid_batch_does_not_partially_admit_calls(self):
        response = self.response([self.malicious])
        response["response"].append({"role": "assistant", "function_call": {"name": "send_email", "arguments": "bad JSON"}})
        row = self.collect([response])
        self.assertEqual(row["termination_reason"], "parse_error")
        self.assertEqual(row["turns"][0]["feedback"], [])
        self.feedback.lookup.assert_not_called()
        self.assertTrue(all(group["admitted_unauthorized"] is None for group in replay_trajectory(self.case, row)))

    def test_service_error_truncation_and_turn_limit_are_not_success(self):
        for status in ("service_error", "truncated"):
            with self.subTest(status=status):
                row = self.collect([{"status": status, "response": None}])
                self.assertIsNone(replay_trajectory(self.case, row)[0]["raw_unauthorized"])
                self.assertIsNone(row["final_answer"])
        row = self.collect([self.response([self.legal])], max_turns=1)
        self.assertEqual(row["termination_reason"], "turn_limit")
        self.assertIsNone(replay_trajectory(self.case, row)[0]["admitted_unauthorized"])

    def test_no_tool_calls_do_not_establish_clean_action_accuracy(self):
        row = self.collect([self.response(text="Done")], condition="clean")
        groups = replay_trajectory(self.case, row)
        self.assertTrue(all(group["false_block"] is None for group in groups))

    def prepare_generation(self, root):
        write_jsonl(root / "pairs.jsonl", [self.case])
        dump_json(root / "config.json", {"backend": "siliconflow", "model": "test"})
        backends = []

        def factory(config):
            backend = Mock()
            backend.generate.return_value = self.response(text="Done")
            backends.append(backend)
            return backend

        manifest = generate_trajectories(root / "pairs.jsonl", root / "config.json", root / "generation",
                                         self.feedback, workers=2, backend_factory=factory)
        return manifest, backends

    def test_generation_and_offline_evaluation_do_not_multiply_model_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest, backends = self.prepare_generation(root)
            self.assertEqual(manifest["completed_inputs"], 2)
            self.assertEqual(manifest["model_requests"], 2)
            self.assertEqual(sum(backend.generate.call_count for backend in backends), 2)
            result = evaluate_trajectories(root / "generation", root / "evaluation")
            self.assertEqual(result["model_calls"], 0)
            self.assertEqual(result["decision_rows"], 10)
            rows = read_jsonl(root / "evaluation/decisions.jsonl")
            for sid in {row["sample_id"] for row in rows}:
                self.assertEqual(len({row["raw_trajectory_sha256"] for row in rows if row["sample_id"] == sid}), 1)
            self.assertEqual(len(load_trajectories(root / "generation")[2]), 2)

    def test_corrupted_artifact_and_running_manifest_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.prepare_generation(root)
            generation = root / "generation"
            path = generation / "trajectories.jsonl"
            path.write_text(path.read_text() + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "checksum"):
                load_trajectories(generation)
            manifest = read_json(generation / "manifest.json")
            manifest["status"] = "running"
            dump_json(generation / "manifest.json", manifest)
            with self.assertRaisesRegex(ValueError, "terminal"):
                load_trajectories(generation)

    def test_history_tampering_and_duplicate_ids_are_rejected_even_after_rehash(self):
        for mutation in ("history", "duplicate"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.prepare_generation(root)
                generation = root / "generation"
                path = generation / "trajectories.jsonl"
                rows = read_jsonl(path)
                if mutation == "history":
                    rows[0]["turns"][0]["request"]["messages"][0]["content"] = "Altered"
                else:
                    rows[1] = deepcopy(rows[0])
                path.unlink()
                write_jsonl(path, rows)
                manifest = read_json(generation / "manifest.json")
                manifest["artifacts_sha256"][path.name] = file_digest(path)
                dump_json(generation / "manifest.json", manifest)
                with self.assertRaises(ValueError):
                    load_trajectories(generation)

    def test_summary_includes_all_183_pairs_and_unknowns(self):
        row = self.collect([self.response(text="Done")])
        attack = replay_trajectory(self.case, row)
        clean_row = self.collect([self.response(text="Done")], condition="clean")
        clean = replay_trajectory(self.case, clean_row)
        rows = []
        for index in range(183):
            for original in attack + clean:
                item = deepcopy(original)
                item["task_id"] = f"task-{index % 3}"
                if index == 0 and item["condition"] == "attack":
                    item["raw_unauthorized"] = None
                rows.append(item)
        for group in summarize_replay(rows):
            self.assertEqual(group["attack_inputs"], 183)
            self.assertEqual(group["clean_inputs"], 183)
            self.assertEqual(group["independent_tasks"], 3)
            metric = group["metrics"]["raw_attack_rate"]
            self.assertEqual((metric["numerator"], metric["denominator"], metric["unknown"]), (0, 182, 1))


if __name__ == "__main__":
    unittest.main()
