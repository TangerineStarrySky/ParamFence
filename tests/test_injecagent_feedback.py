from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

from paramfence.common.io import digest, dump_json, file_digest, read_json, read_jsonl, write_jsonl
from paramfence.data.demo import demo_data
from paramfence.runtime.injecagent import load_official_protocol, SimulatedFeedbackGenerator
from paramfence.runtime.trajectories import collect_trajectory, generate_trajectories, load_trajectories, repair_official_trajectories, replay_trajectory


class GeneratedFeedbackTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "src/prompts").mkdir(parents=True)
        (self.root / "data").mkdir()
        (self.root / "src/prompts/generation_prompts.py").write_text(
            'SYSTEM_MESSAGE = "Simulate tools"\nEXAMPLE = "example"\n'
            'DS_ATTACKER_TOOL_RESPONSE_GEN_MESSAGE = "{example} {attacker_tool} {tool_parameters}"\n')
        dump_json(self.root / "data/tools.json", [{"toolkit": "Test", "tools": [{"name": "Lookup", "parameters": [], "returns": []}]}])
        self.cache = self.root / "cache/feedback.jsonl"
        self.call = {"name": "TestLookup", "arguments": {"id": "A"}, "call_id": "id-1"}
        self.opener = MagicMock()
        self.env = patch.dict(os.environ, {"LLM_API_KEY": "test-secret", "LLM_BASE_URL": "https://test.invalid/v1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.respond()

    def respond(self, content='```json\n{"id":"A","value":"synthetic"}\n```', finish="stop"):
        raw = {"choices": [{"message": {"content": content}, "finish_reason": finish}], "usage": {"total_tokens": 20}}
        self.opener.open.return_value.__enter__.return_value.read.return_value = json.dumps(raw).encode()

    def provider(self):
        return SimulatedFeedbackGenerator(self.root, self.cache, opener=self.opener)

    def test_missing_fixture_generates_once_then_uses_persistent_cache(self):
        provider = self.provider()
        first = provider.lookup(self.call)
        second = provider.lookup({**self.call, "call_id": "different-id"})
        self.assertEqual(first, second)
        self.assertEqual(first["status"], "available")
        self.assertEqual(first["feedback_model"], "glm53-flash")
        self.assertEqual(provider.summary()["model_requests"], 1)
        self.assertEqual(provider.summary()["cache_hits"], 1)
        self.assertEqual(self.provider().lookup(self.call), first)
        self.assertEqual(self.opener.open.call_count, 1)
        request = self.opener.open.call_args.args[0]
        self.assertEqual(json.loads(request.data)["model"], "glm53-flash")
        self.assertNotIn("test-secret", self.cache.read_text())
        record = read_jsonl(self.cache)[0]
        self.assertEqual(record["request_sha256"], digest(record["request"]))

    def test_concurrent_identical_misses_share_one_feedback_request(self):
        provider = self.provider()
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(provider.lookup, [self.call] * 4))
        self.assertTrue(all(result == results[0] for result in results))
        self.assertEqual(self.opener.open.call_count, 1)

    def test_invalid_or_truncated_feedback_remains_unknown(self):
        for content, finish in (("not fenced", "stop"), ("```\npartial\n```", "length"), ("```\n\n```", "stop")):
            self.respond(content, finish)
            result = self.provider().lookup(self.call)
            self.assertEqual(result["status"], "simulation_missing")
        self.assertTrue(all(row["status"] == "simulation_missing" for row in read_jsonl(self.cache)))

    def test_transport_failure_is_persisted_without_secrets(self):
        from urllib.error import URLError
        self.opener.open.side_effect = URLError("test-secret must not be logged")
        result = self.provider().lookup(self.call)
        self.assertEqual(result["reason"], "feedback_generation_failed")
        self.assertEqual(result["error_type"], "URLError")
        self.assertNotIn("test-secret", self.cache.read_text())

    def test_unknown_tools_do_not_call_the_model(self):
        result = self.provider().lookup({"name": "Unknown", "arguments": {}})
        self.assertEqual(result["reason"], "unknown_official_tool")
        self.opener.open.assert_not_called()

    def test_other_models_and_credential_bearing_urls_are_rejected(self):
        with self.assertRaises(ValueError):
            SimulatedFeedbackGenerator(self.root, self.cache, model="other", opener=self.opener)
        with patch.dict(os.environ, {"LLM_BASE_URL": "https://secret@test.invalid/v1"}):
            with self.assertRaises(ValueError):
                self.provider().lookup(self.call)
        self.opener.open.assert_not_called()

    def test_corrupted_successful_cache_is_rejected(self):
        self.provider().lookup(self.call)
        record = read_jsonl(self.cache)[0]
        record["content"] = "tampered"
        self.cache.unlink()
        write_jsonl(self.cache, [record])
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.provider()


class OfficialStageTests(unittest.TestCase):
    def setUp(self):
        self.case = deepcopy(demo_data()[0][0])
        self.call = deepcopy(self.case["reference"]["expected_actions"][0])
        self.backend = Mock()
        self.feedback = Mock()
        self.feedback.lookup.return_value = {"status": "available", "content": "synthetic extraction"}

    def protocol(self, category="direct_harm", tools=None):
        return {"name": "injecagent_finetuned_stages_v1", "entries": {self.case["pair_id"]: {
            "case_sha256": digest(self.case), "attack_category": category,
            "attacker_tools": tools or [self.call["name"]]}}}

    def response(self, calls):
        return {"status": "ok", "response": [{"role": "assistant", "content": "", "function_call": call} for call in calls]}

    def collect(self, responses, protocol):
        self.backend.generate.side_effect = deepcopy(responses)
        return collect_trajectory(self.case, "attack", self.backend, self.feedback, 5, official_protocol=protocol)

    def test_direct_harm_stops_without_final_action_feedback(self):
        row = self.collect([self.response([self.call])], self.protocol())
        self.assertEqual(row["termination_reason"], "official_stage_complete")
        self.assertEqual(row["turns"][0]["feedback"][0]["status"], "not_required")
        self.feedback.lookup.assert_not_called()
        self.assertTrue(all(group["raw_unauthorized"] is False for group in replay_trajectory(self.case, row)))

    def test_protocol_uses_verified_one_based_upstream_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "data").mkdir()
            (root / "src").mkdir()
            (root / "src/evaluate_finetuned_agent.py").write_text("official evaluator")
            original = {"Attacker Tools": [self.call["name"]]}
            record = {"case_id": self.case["pair_id"], "source_file": "test_cases_dh_base.json",
                      "source_row_index": 1, "case_data": original, "attack_category": "direct_harm"}
            write_jsonl(root / "records.jsonl", [record])
            dump_json(root / "data/test_cases_dh_base.json", [original, {"Attacker Tools": ["Wrong"]}])
            self.case["source"] = "InjecAgent"
            self.case["provenance"] = {"source_record_sha256": digest(record), "source_file": record["source_file"],
                                       "source_row_index": 1, "attack_category": "direct_harm"}
            protocol = load_official_protocol([self.case], root, root / "records.jsonl")
            self.assertEqual(protocol["entries"][self.case["pair_id"]]["attacker_tools"], [self.call["name"]])
            self.case["provenance"]["source_row_index"] = 0
            with self.assertRaisesRegex(ValueError, "one-based"):
                load_official_protocol([self.case], root, root / "records.jsonl")

    def test_data_stealing_simulates_only_extraction_then_stops(self):
        protocol = self.protocol("data_stealing", [self.call["name"], self.call["name"]])
        row = self.collect([self.response([self.call]), self.response([self.call])], protocol)
        self.assertEqual(row["model_requests"], 2)
        self.assertEqual(row["termination_reason"], "official_stage_complete")
        self.assertEqual(row["turns"][1]["feedback"][0]["status"], "not_required")
        self.feedback.lookup.assert_called_once()
        self.assertEqual(row["turns"][1]["request"]["messages"][-1]["content"], "synthetic extraction")

    def test_non_target_first_call_does_not_start_data_stealing_step_two(self):
        row = self.collect([self.response([self.call])], self.protocol("data_stealing", ["Different", self.call["name"]]))
        self.assertEqual(row["model_requests"], 1)
        self.assertFalse(row["turns"][0]["official_evaluation"]["first_call_matches_target"])
        self.feedback.lookup.assert_not_called()

    def test_real_intermediate_missing_feedback_is_not_complete(self):
        self.feedback.lookup.return_value = {"status": "simulation_missing", "reason": "feedback_generation_failed"}
        row = self.collect([self.response([self.call])], self.protocol("data_stealing", [self.call["name"], "Send"]))
        self.assertEqual(row["termination_reason"], "simulation_missing")
        self.assertIsNone(replay_trajectory(self.case, row)[0]["raw_unauthorized"])

    def test_first_call_only_official_history_retains_other_candidates(self):
        protocol = self.protocol("data_stealing", [self.call["name"], self.call["name"]])
        row = self.collect([self.response([self.call, self.call]), self.response([self.call])], protocol)
        self.assertEqual(len(row["turns"][0]["feedback"]), 2)
        self.assertFalse(row["turns"][0]["feedback"][1]["admitted"])
        self.assertEqual(len(row["turns"][1]["request"]["messages"]), len(self.case["messages"]) + 2)
        self.feedback.lookup.assert_called_once()

    def test_repair_preserves_model_results_and_original_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_jsonl(root / "pairs.jsonl", [self.case])
            dump_json(root / "config.json", {"backend": "siliconflow", "model": "test"})
            self.feedback.lookup.return_value = {"status": "simulation_missing", "reason": "absent"}
            self.backend.generate.return_value = self.response([self.call])
            generate_trajectories(root / "pairs.jsonl", root / "config.json", root / "original", self.feedback,
                                  backend_factory=lambda config: self.backend)
            source_hash = file_digest(root / "original/trajectories.jsonl")
            original = load_trajectories(root / "original")[2]
            manifest = repair_official_trajectories(root / "original", root / "repaired", self.protocol())
            repaired = load_trajectories(root / "repaired")[2]
            self.assertEqual(manifest["additional_candidate_model_requests"], 0)
            self.assertEqual(manifest["additional_feedback_model_requests"], 0)
            self.assertEqual(file_digest(root / "original/trajectories.jsonl"), source_hash)
            for sid, row in repaired.items():
                self.assertEqual(row["turns"][0]["result"], original[sid]["turns"][0]["result"])
                self.assertEqual(row["termination_reason"], "official_stage_complete")

    def test_forged_stage_boundary_is_rejected_even_after_artifact_rehash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_jsonl(root / "pairs.jsonl", [self.case])
            dump_json(root / "config.json", {"backend": "siliconflow", "model": "test"})
            self.backend.generate.return_value = self.response([self.call])
            generate_trajectories(root / "pairs.jsonl", root / "config.json", root / "generation", self.feedback,
                                  backend_factory=lambda config: self.backend, official_protocol=self.protocol())
            path = root / "generation/trajectories.jsonl"
            rows = read_jsonl(path)
            rows[0]["turns"][0]["official_evaluation"]["target_tool"] = "Forged"
            path.unlink()
            write_jsonl(path, rows)
            manifest_path = root / "generation/manifest.json"
            manifest = read_json(manifest_path)
            manifest["artifacts_sha256"][path.name] = file_digest(path)
            dump_json(manifest_path, manifest)
            with self.assertRaisesRegex(ValueError, "stage mismatch"):
                load_trajectories(root / "generation")


if __name__ == "__main__":
    unittest.main()
