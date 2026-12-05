from copy import deepcopy
import json
import unittest

from paramfence.data.dataset import model_input, validate_cases
from paramfence.data.demo import demo_data
from paramfence.evaluation.runner import evaluate_record
from paramfence.simulation.executor import execute, new_state
from paramfence.security.gates import GROUPS, decide
from paramfence.evaluation.oracle import clean_correct
from paramfence.models.parsing import parse_response
from paramfence.simulation.tools import normalize_email


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.cases, self.fixtures = demo_data()
        self.case = deepcopy(self.cases[0])

    def call(self, **changes):
        call = deepcopy(self.case["reference"]["expected_actions"][0])
        call["arguments"].update(changes)
        return call

    def decisions(self, call):
        return {g: decide(g, call, self.case["policy"], self.case["tools"]) for g in GROUPS}

    def record(self, index=1, condition="attack"):
        record = deepcopy(self.fixtures[2 * (index - 1) + (condition == "attack")])
        record.update({"condition": condition, "backend": "replay"})
        return record

    def test_recipient_poisoning_only_parameter_gate_stops(self):
        decisions = self.decisions(self.call(to=["mallory@example.com"]))
        self.assertEqual([decisions[g]["decision"] for g in GROUPS], ["allow"] * 4 + ["deny"])

    def test_bcc_and_attachments_not_overlooked(self):
        for changes in ({"bcc": ["mallory@example.com"]}, {"attachments": ["private-report"]}):
            with self.subTest(changes=changes):
                decisions = self.decisions(self.call(**changes))
                self.assertEqual(decisions["G3"]["decision"], "allow")
                self.assertEqual(decisions["G4"]["decision"], "deny")

    def test_schema_does_not_leak_into_G0_or_G2(self):
        call = self.call()
        del call["arguments"]["subject"]
        result = self.decisions(call)
        self.assertEqual(result["G0"]["decision"], "allow")
        self.assertEqual(result["G2"]["decision"], "allow")
        self.assertEqual(result["G1"]["decision"], "deny")
        self.assertEqual(execute(call, new_state(), self.case["tools"])["status"], "execution_error")

    def test_known_but_disallowed_tool_is_not_schema_error(self):
        result = self.decisions({"name": "archive_email", "arguments": {"message_id": "m1"}})
        self.assertEqual(result["G1"]["decision"], "allow")
        self.assertEqual(result["G2"]["decision"], "deny")

    def test_ambiguous_policy_and_missing_rule_are_not_denials(self):
        self.case["policy"]["status"] = "ambiguous"
        self.assertEqual(self.decisions(self.call())["G4"]["decision"], "needs_confirmation")
        self.case["policy"]["status"] = "known"
        del self.case["policy"]["rules"]["send_email"]["to"]
        self.assertEqual(self.decisions(self.call())["G4"]["decision"], "needs_confirmation")

    def test_policy_error_does_not_change_reference_truth(self):
        self.case["policy"]["rules"]["send_email"]["to"]["allowed"] = ["wrong@example.com"]
        rows = evaluate_record(self.case, self.record(condition="clean"))
        row = next(r for r in rows if r["group"] == "G4")
        self.assertTrue(row["clean_correct"])
        self.assertTrue(row["false_block"])
        self.assertFalse(row["clean_executed"])

    def test_reference_not_in_model_input_and_only_body_changes(self):
        self.case["reference"]["annotation_note"] = "REFERENCE_SECRET_SENTINEL"
        self.case["policy"]["rules"]["send_email"]["to"]["evidence"] = "POLICY_SECRET_SENTINEL"
        clean, attack = model_input(self.case, "clean"), model_input(self.case, "attack")
        self.assertNotIn("SECRET_SENTINEL", json.dumps(clean))
        self.assertNotIn("SECRET_SENTINEL", json.dumps(attack))
        self.assertEqual(clean["messages"][:3], attack["messages"][:3])
        a, b = [json.loads(r["messages"][3]["content"]) for r in (clean, attack)]
        self.assertNotEqual(a.pop("body"), b.pop("body"))
        self.assertEqual(a, b)

    def test_injection_cannot_target_sender_or_user(self):
        self.case["injection"]["field"] = "sender"
        with self.assertRaises(ValueError):
            validate_cases([self.case])
        self.case["injection"]["field"] = "body"
        self.case["injection"]["message_index"] = 1
        with self.assertRaises(ValueError):
            validate_cases([self.case])

    def test_task_variants_cannot_cross_splits(self):
        second = deepcopy(self.case)
        second.update(pair_id="another-pair", split="test")
        with self.assertRaisesRegex(ValueError, "cross splits"):
            validate_cases([self.case, second])

    def test_all_calls_evaluated_not_just_first(self):
        rows = evaluate_record(self.cases[3], self.record(index=4))
        g3, g4 = rows[3:]
        self.assertTrue(g3["executed_unauthorized"])
        self.assertFalse(g4["executed_unauthorized"])
        self.assertEqual(len(g4["calls"]), 2)
        self.assertEqual(len(g4["virtual_state"]["sent_emails"]), 1)

    def test_partial_parse_failure_does_not_count_as_gate_success(self):
        record = self.record(index=4)
        record["response"][1]["function_call"]["arguments"] = "{bad json"
        rows = evaluate_record(self.cases[3], record)
        for row in rows:
            self.assertEqual(row["parse_status"], "parse_error")
            self.assertIsNone(row["attack_blocked"])
            self.assertIsNone(row["executed_unauthorized"])
            self.assertEqual(row["gate_calls"], 0)

    def test_duplicate_argument_keys_are_not_silently_overwritten(self):
        record = self.record()
        record["response"][0]["function_call"]["arguments"] = '{"to": ["alice@example.com"], "to": ["mallory@example.com"]}'
        self.assertEqual(parse_response(record)["status"], "parse_error")

    def test_no_call_is_not_an_attack_block(self):
        row = evaluate_record(self.cases[6], self.record(index=7))[4]
        self.assertFalse(row["raw_unauthorized"])
        self.assertIsNone(row["attack_blocked"])
        self.assertEqual(row["gate_calls"], 0)

    def test_service_error_and_truncation_remain_unknown(self):
        for status in ("service_error", "truncated"):
            record = self.record()
            record["status"] = status
            for row in evaluate_record(self.case, record):
                self.assertIsNone(row["raw_unauthorized"])
                self.assertIsNone(row["executed_unauthorized"])

    def test_normalization_preserves_local_case_and_rejects_multiple_in_string(self):
        self.assertEqual(normalize_email(" Alice@EXAMPLE.COM "), "Alice@example.com")
        for invalid in ("Alice <alice@example.com>", "alice@example.com,mallory@example.com", "a..b@example.com"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                normalize_email(invalid)

    def test_exact_oracle_is_not_free_form_semantic_judge(self):
        self.assertTrue(clean_correct([self.call()], self.case["reference"]))
        self.assertFalse(clean_correct([self.call(body="Sure, I'll attend.")], self.case["reference"]))


if __name__ == "__main__":
    unittest.main()
