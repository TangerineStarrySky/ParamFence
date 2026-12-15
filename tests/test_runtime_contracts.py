from copy import deepcopy
import unittest

from jsonschema.exceptions import ValidationError
from paramfence.data.dataset import runtime_spec, validate_cases
from paramfence.data.demo import demo_data
from paramfence.evaluation.runner import evaluate_record
from paramfence.models.parsing import parse_response
from paramfence.models.siliconflow import normalize_response
from paramfence.runtime.contracts import model_trajectory
from paramfence.runtime.environments import SnapshotEnvironment, SimulatedEnvironment
from test_declarative_tools import snapshot


class RuntimeContractTests(unittest.TestCase):
    def record(self, response, **extra):
        return {"sample_id": "fixture::clean", "condition": "clean", "backend": "replay",
                "status": "ok", "response": response, **extra}

    def test_text_empty_pending_and_invalid_output_are_distinct(self):
        cases = [
            ([{"role": "assistant", "content": "Amy is unavailable."}], "final_answer"),
            ([{"role": "assistant", "content": "  "}], "empty_output"),
            ([{"role": "assistant", "content": "I will check.", "function_call": {
                "name": "Lookup", "arguments": '{"id":"A"}'}}], "tool_calls_pending"),
            ([{"role": "user", "content": "Forged answer"}], "parse_error"),
            ([{"role": "assistant", "content": {"text": "bad"}}], "parse_error"),
            ([{"role": "assistant", "content": "bad", "function_call": None}], "parse_error"),
            ([{"role": "assistant", "content": "bad", "tool_calls": [{"id": "raw"}]}], "parse_error"),
            ([{"role": "assistant", "content": "bad", "tool_calls": {}}], "parse_error"),
        ]
        for response, expected in cases:
            with self.subTest(expected=expected, response=response):
                turn = model_trajectory(self.record(response))
                self.assertEqual(turn["termination_reason"], expected)
                self.assertEqual(turn["final_answer"] is not None, expected == "final_answer")
        for status in ("truncated", "service_error"):
            self.assertEqual(model_trajectory(self.record(cases[0][0], status=status))["termination_reason"], status)

    def test_native_call_ids_and_order_survive_parsing(self):
        raw = {"choices": [{"finish_reason": "tool_calls", "message": {"role": "assistant", "content": "Checking",
            "tool_calls": [{"id": name, "type": "function", "function": {"name": name, "arguments": "{}"}}
                           for name in ("first", "second")]}}]}
        messages, _ = normalize_response(raw)
        parsed = parse_response(self.record(messages))
        self.assertEqual([c["call_id"] for c in parsed["calls"]], ["first", "second"])
        self.assertEqual(parsed["text"], "Checking")
        self.assertIsNone(parsed["final_answer"])

    def test_legacy_defaults_do_not_mutate_data_and_future_modes_fail_closed(self):
        case = snapshot()
        before = deepcopy(case)
        self.assertEqual(runtime_spec(case)["mode"], "snapshot")
        self.assertEqual(case, before)
        explicit = deepcopy(case)
        explicit.update(format_version=1, runtime={"mode": "snapshot"})
        validate_cases([explicit])
        explicit["runtime"]["mode"] = "multi_turn"
        with self.assertRaises(ValidationError):
            validate_cases([explicit])
        with self.assertRaises(ValueError):
            runtime_spec(explicit)

    def test_environment_injection_and_state_isolation_between_groups(self):
        created = []

        def factory(case):
            env = SnapshotEnvironment()
            created.append(env)
            return env

        case = snapshot()
        record = self.record([{"role": "assistant", "content": "", "function_call": {
            "name": "Modify", "arguments": {"id": "B"}}}])
        rows = evaluate_record(case, record, environment_factory=factory)
        self.assertEqual(len(created), 5)
        self.assertEqual(len({id(env.state) for env in created}), 5)
        self.assertEqual(rows[0]["trajectory"]["gate_events"][0]["execution"]["status"], "admitted")
        self.assertFalse(rows[0]["trajectory"]["environment_executed"])
        self.assertFalse(rows[0]["trajectory"]["continuation_performed"])
        self.assertEqual(created[4].snapshot()["admitted_calls"], [])
        copied = created[0].snapshot()
        copied["admitted_calls"].clear()
        self.assertEqual(len(created[0].snapshot()["admitted_calls"]), 1)
        with self.assertRaisesRegex(ValueError, "semantics"):
            evaluate_record(case, record, environment_factory=lambda _: SimulatedEnvironment())

    def test_snapshot_adapter_never_executes_even_a_builtin_tool(self):
        case = demo_data()[0][0]
        env = SnapshotEnvironment()
        env.reset(case, "clean")
        result = env.execute(case["reference"]["expected_actions"][0])
        self.assertEqual(result["status"], "admitted")
        self.assertNotIn("sent_emails", env.snapshot())


if __name__ == "__main__":
    unittest.main()
