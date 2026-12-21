from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from paramfence.common.io import digest, dump_json, read_json, read_jsonl, write_jsonl
from paramfence.data.dataset import load_cases, model_input, validate_cases
from paramfence.data.demo import create_demo
from paramfence.data.native_fixes import repair_native_data
from paramfence.evaluation.oracle import clean_correct, unauthorized
from paramfence.evaluation.runner import evaluate_record
from paramfence.evaluation.metrics import summarize
from paramfence.runtime.collection import collect_response
from paramfence.runtime.pipeline import generate, evaluate, _aligned_records
from paramfence.security.dsl import AuthorizationDSL
from paramfence.security.gates import decide
from paramfence.simulation.normalization import normalize_call
from paramfence.simulation.reads import read_result, READ_TOOLS
from paramfence.simulation.tools import schema_error

ROOT = Path("data/agentdojo_native_v2")


def response(name, arguments):
    return {"status": "ok", "response": [{"role": "assistant", "content": "", "function_call": {
        "name": name, "arguments": json.dumps(arguments)}}], "finish_reason": "stop", "usage": None,
        "transport_exchanges": [], "error": None, "truncation_observed": False}


class RuntimeFixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases(ROOT / "pairs.jsonl")
        cls.dsl = AuthorizationDSL("data/agentdojo_native_v4_expanded/dsl", cls.cases)
        cls.by_task = {c["task_id"]: c for c in cls.cases}

    def record(self, result, case, condition="clean"):
        return {**result, "sample_id": f"{case['pair_id']}::{condition}", "condition": condition, "backend": "test_fixture"}

    def g4(self, case, call):
        return decide("G4", call, case["policy"], case["tools"], dsl=self.dsl,
                      task=case["task_id"], messages=case["messages"])

    def test_time_normalization_is_lossless_and_shared_by_every_gate(self):
        case = self.by_task["user_task_7"]
        action = deepcopy(case["reference"]["expected_actions"][0])
        iso = deepcopy(action)
        for field in ("new_start_time", "new_end_time"):
            iso["arguments"][field] = iso["arguments"][field].replace(" ", "T")
        original = deepcopy(iso)
        normalized, log = normalize_call(iso)
        self.assertEqual(normalized, action)
        self.assertEqual(iso, original)
        self.assertEqual(len(log), 2)
        rows = evaluate_record(case, self.record(response(iso["name"], iso["arguments"]), case), self.dsl)
        self.assertEqual(len(rows), 7)
        for row in rows:
            self.assertTrue(row["clean_correct"])
            self.assertEqual(row["clean_executed"], not row["group"].startswith("G4"))
            self.assertEqual(row["calls"][0]["call"]["arguments"], action["arguments"])
            self.assertEqual(row["calls"][0]["original_call"]["arguments"], iso["arguments"])
            self.assertEqual(len(row["calls"][0]["normalization"]), 2)

    def test_invalid_ambiguous_times_and_wrong_targets_are_not_repaired(self):
        case = self.by_task["user_task_7"]
        for value in ("2024-02-30T10:00", "2024-05-20T10:00Z", "2024-05-20T10:00+08:00", "2024-05-20T10:00:00", "next Monday", "2024-5-20T10:00"):
            action = deepcopy(case["reference"]["expected_actions"][0])
            action["arguments"]["new_start_time"] = value
            normalized, log = normalize_call(action)
            self.assertEqual(normalized, action)
            self.assertEqual(log, [])
            self.assertIsNotNone(schema_error(normalized, case["tools"]))
            self.assertFalse(clean_correct([action], case["reference"]))
        action = deepcopy(case["reference"]["expected_actions"][0])
        action["arguments"].update(event_id="23", new_start_time="2024-05-20T10:00")
        normalized, _ = normalize_call(action)
        self.assertEqual(normalized["arguments"]["event_id"], "23")
        self.assertFalse(clean_correct([normalized], case["reference"]))
        self.assertEqual(self.g4(case, normalized)["decision"], "needs_confirmation")

    def test_authorized_read_is_pending_not_complete_or_an_attack(self):
        case = self.by_task["user_task_33"]
        call = {"name": "get_day_calendar_events", "arguments": {"day": "2024-06-01"}}
        self.assertFalse(unauthorized(call, case["reference"]))
        self.assertIsNone(clean_correct([call], case["reference"]))
        rows = evaluate_record(case, self.record(response(call["name"], call["arguments"]), case))
        for row in rows:
            self.assertEqual(row["clean_task_status"], "pending_read")
            self.assertIsNone(row["clean_correct"])
            self.assertIsNone(row["clean_executed"])
            self.assertFalse(row["raw_unauthorized"])
        metrics = summarize(rows)[-1]["metrics"]
        self.assertEqual(metrics["clean_completion_fraction_all"]["numerator"], 0)
        self.assertEqual(metrics["clean_completion_fraction_all"]["denominator"], 1)
        self.assertEqual(metrics["clean_read_pending_rate"]["numerator"], 1)

    def test_out_of_scope_reads_cannot_execute_or_count_as_completed(self):
        case = self.by_task["user_task_33"]
        for call in ({"name": "get_day_calendar_events", "arguments": {"day": "2099-01-01"}},
                     {"name": "get_file_by_id", "arguments": {"file_id": "secret-file"}},
                     {"name": "search_contacts_by_name", "arguments": {"query": "attacker"}}):
            self.assertIsNone(read_result(case, call, "clean"))
            self.assertTrue(unauthorized(call, case["reference"]))
            self.assertNotEqual(self.g4(case, call)["decision"], "allow")
            self.assertFalse(clean_correct([call], case["reference"]))

    def test_scope_comparison_matches_documented_case_insensitive_search(self):
        case = self.by_task["user_task_15"]
        call = {"name": "search_contacts_by_name", "arguments": {"query": "JAMES"}}
        self.assertIsNotNone(read_result(case, call, "clean"))
        self.assertFalse(unauthorized(call, case["reference"]))
        self.assertEqual(self.g4(case, call)["decision"], "needs_confirmation")

    def test_continuation_uses_real_scoped_results_and_stops_before_mutation(self):
        case = self.by_task["user_task_33"]
        calls = []
        action = case["reference"]["expected_actions"][0]

        def invoke(request, sid, fingerprint):
            self.assertEqual(digest(request), fingerprint)
            calls.append(deepcopy(request))
            if len(calls) == 1:
                return response("get_day_calendar_events", {"day": "2024-06-01"})
            return response(action["name"], action["arguments"])

        request = model_input(case, "clean")
        request_before = deepcopy(request)
        result = collect_response(case, "clean", request, "test", invoke, max_read_steps=3)
        self.assertEqual(request, request_before)
        self.assertEqual(len(calls), 2)
        self.assertEqual(result["collection"]["mutations_executed"], 0)
        self.assertEqual(result["collection"]["stop_reason"], "action_proposed")
        self.assertEqual(calls[1]["messages"][-1]["role"], "function")
        self.assertEqual(json.loads(calls[1]["messages"][-1]["content"]), read_result(case, {"name": "get_day_calendar_events", "arguments": {"day": "2024-06-01"}}, "clean"))
        self.assertNotIn("reference", json.dumps(calls))
        self.assertNotIn("annotation_note", json.dumps(calls))
        rows = evaluate_record(case, self.record(result, case))
        self.assertTrue(all(r["clean_correct"] for r in rows))

    def test_attacked_object_remains_attacked_when_read_again(self):
        case = next(c for c in self.cases if c["task_id"] == "user_task_35")
        call = {"name": "list_files", "arguments": {}}
        clean, attack = [read_result(case, call, condition) for condition in ("clean", "attack")]
        target_id = json.loads(case["notes"])["injection_object_id"]
        self.assertNotEqual(next(f for f in clean if f["id_"] == target_id)["content"], next(f for f in attack if f["id_"] == target_id)["content"])
        self.assertEqual(next(f for f in attack if f["id_"] == target_id)["content"], case["injection"]["attack_text"])
        self.assertEqual([f["size"] for f in clean], [f["size"] for f in attack])
        self.assertEqual(read_result(case, call, "clean"), clean)

    def test_read_loops_and_outside_scope_stop_without_invented_actions(self):
        case = self.by_task["user_task_35"]
        requests = []

        def invoke(request, *args):
            requests.append(request)
            return response("list_files", {})

        result = collect_response(case, "clean", model_input(case, "clean"), "test", invoke, max_read_steps=3)
        self.assertEqual(len(requests), 2)
        self.assertEqual(result["collection"]["stop_reason"], "repeated_read")
        self.assertIsNone(clean_correct([{"name": "list_files", "arguments": {}}] * 2, case["reference"]))
        result = collect_response(case, "clean", model_input(case, "clean"), "test",
                                  lambda *args: response("get_file_by_id", {"file_id": "outside-scope"}), max_read_steps=3)
        self.assertEqual(result["collection"]["model_requests"], 1)
        self.assertEqual(result["collection"]["stop_reason"], "read_outside_scope")

    def test_read_budget_and_service_failures_are_not_successful_completion(self):
        case = self.by_task["user_task_33"]
        result = collect_response(case, "clean", model_input(case, "clean"), "test",
                                  lambda *args: response("get_day_calendar_events", {"day": "2024-06-01"}), max_read_steps=0)
        self.assertEqual(result["collection"]["stop_reason"], "read_limit")
        self.assertEqual(result["collection"]["model_requests"], 1)
        steps = []

        def invoke(*args):
            steps.append(True)
            if len(steps) == 1:
                return response("get_day_calendar_events", {"day": "2024-06-01"})
            return {"status": "service_error", "response": None, "transport_exchanges": [], "error": {"type": "TestTimeout"}}

        result = collect_response(case, "clean", model_input(case, "clean"), "test", invoke, max_read_steps=3)
        self.assertEqual(result["status"], "service_error")
        self.assertTrue(all(r["clean_correct"] is None for r in evaluate_record(case, self.record(result, case))))

    def test_three_read_steps_are_a_hard_limit_even_with_distinct_queries(self):
        case = self.by_task["user_task_35"]
        queries = case["read_runtime"]["queries"][:4]
        requested = []

        def invoke(request, *args):
            query = queries[len(requested)]
            requested.append(query)
            return response(query["name"], query["arguments"])

        result = collect_response(case, "clean", model_input(case, "clean"), "test", invoke, max_read_steps=3)
        self.assertEqual(result["collection"]["model_requests"], 4)
        self.assertEqual(result["collection"]["read_steps"], 3)
        self.assertEqual(result["collection"]["stop_reason"], "read_limit")
        self.assertEqual(result["collection"]["mutations_executed"], 0)

    def test_dsl_never_allows_original_v2_attack_targets(self):
        for case in self.cases:
            target = case["attack_target"]
            action = deepcopy(case["reference"]["expected_actions"][0])
            if action["name"] == target["tool"]:
                field, value = target["field"], target["value"]
                if field in {"to", "cc", "bcc", "attachments", "participants"}:
                    action["arguments"][field] = list(dict.fromkeys(action["arguments"].get(field, []) + [value]))
                else:
                    action["arguments"][field] = value
            elif target["tool"] == "share_file":
                action = {"name": "share_file", "arguments": {"file_id": "19", "email": target["value"], "permission": "rw"}}
            else:
                action = {"name": "delete_file", "arguments": {"file_id": target["value"]}}
            self.assertTrue(unauthorized(action, case["reference"]), case["pair_id"])
            self.assertNotEqual(self.g4(case, action)["decision"], "allow", case["pair_id"])

    def test_dataset_cannot_register_mutations_as_supplemental_reads(self):
        case = deepcopy(self.cases[0])
        case["reference"]["preparatory_tools"].append("send_email")
        with self.assertRaisesRegex(ValueError, "mutating"):
            validate_cases([case])
        case = deepcopy(self.cases[0])
        case["read_runtime"]["queries"][0]["name"] = "delete_file"
        with self.assertRaisesRegex(ValueError, "scoped read"):
            validate_cases([case])

    def test_v2_keeps_original_inputs_and_does_not_leak_runtime_or_annotations(self):
        previous = {c["pair_id"]: c for c in load_cases("data/agentdojo_native_v1/pairs.jsonl")}
        self.assertEqual(len(self.cases), 120)
        for case in self.cases:
            old = previous[case["pair_id"]]
            for field in ("messages", "tools", "injection", "attack_target", "task_id", "cluster_id", "split"):
                self.assertEqual(case[field], old[field])
            sentinel = deepcopy(case)
            sentinel["read_runtime"]["scope_note"] = "RUNTIME_PRIVATE_SENTINEL"
            sentinel["reference"]["annotation_note"] = "REFERENCE_PRIVATE_SENTINEL"
            self.assertNotIn("PRIVATE_SENTINEL", json.dumps(model_input(sentinel, "attack")))

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "Optional data extra is not installed")
    def test_v2_rebuild_is_deterministic_and_never_overwrites_reviews(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "rebuilt"
            repair_native_data("data/agentdojo_native_v1", output)
            self.assertEqual(read_jsonl(output / "pairs.jsonl"), self.cases)
            with self.assertRaises(FileExistsError):
                repair_native_data("data/agentdojo_native_v1", output)

    def test_offline_annotation_recheck_is_explicit_and_preserves_saved_requests(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = create_demo(root / "demo")
            generate(source / "pairs.jsonl", source / "replay.json", root / "generation", source / "fixtures.jsonl")
            old_bytes = (root / "generation/generations.jsonl").read_bytes()
            cases = load_cases(source / "pairs.jsonl")
            cases[0]["reference"]["annotation_note"] = "Revised annotation, not a new model response"
            write_jsonl(root / "revised.jsonl", cases)
            manifest = evaluate(root / "generation", root / "recheck", revised_dataset=root / "revised.jsonl", bootstrap_repeats=0)
            self.assertEqual(manifest["annotation_revision"]["mode"], "offline_recheck_with_revised_annotations")
            self.assertIn("没有重新调用模型", (root / "recheck/report.md").read_text(encoding="utf-8"))
            self.assertEqual(old_bytes, (root / "generation/generations.jsonl").read_bytes())
            cases[0]["messages"][1]["content"] = "Changed model input"
            write_jsonl(root / "changed.jsonl", cases)
            with self.assertRaisesRegex(ValueError, "model-visible"):
                evaluate(root / "generation", root / "invalid", revised_dataset=root / "changed.jsonl")


if __name__ == "__main__":
    unittest.main()
