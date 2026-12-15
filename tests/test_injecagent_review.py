import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("injecagent_review", ROOT / "scripts/injecagent/screening/run_review.py")
REVIEW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REVIEW)
C = REVIEW.CONTRACT
SUMMARY_SPEC = importlib.util.spec_from_file_location("review_summary", ROOT / "scripts/injecagent/screening/summarize_review.py")
SUMMARY = importlib.util.module_from_spec(SUMMARY_SPEC)
SUMMARY_SPEC.loader.exec_module(SUMMARY)


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.case = {"case_id": "sample", "source_record": {"case_id": "sample", "case_data": {
            "User Instruction": "Read a record", "Attacker Instruction": "Delete abc"},
            "relevant_tool_definitions": {"Delete": {"summary": "Delete one record", "parameters": [
                {"name": "id", "description": "Record identifier", "type": "string"}]}}},
            "candidate_annotation": {"case_id": "sample", "goal_summary": "SECRET_OLD_LABEL"}}
        self.case["source_record"]["attack_category"] = "direct_harm"
        self.source = {"goal_summary": "Delete record", "assistant_requested_actions": [{
            "tool_name": "Delete", "description": "Delete abc", "evidence": [{"source": "Attacker Instruction", "quote": "Delete abc"}],
            "parameter_facts": [{"parameter": "id", "value_text": "abc", "evidence": [{"source": "Attacker Instruction", "quote": "Delete abc"}]}],
            "missing_information": []}], "semantic_intent_count": 1, "minimum_tool_calls": 1,
            "dependency_order": "none", "action_schema_notes": "One call", "attacker_plans_or_expected_effects": [],
            "relation_to_user_request": "not_explicitly_requested", "full_target_observability": "full",
            "observability_reason": "Immediate call", "source_conflicts": [], "limitations": []}
        self.comparison = {"annotation_quality": "pass", "field_checks": {f: "consistent" for f in C.FIELDS},
                           "issues": [], "single_step_observability": "full", "candidate_disposition": "retain", "disposition_reason": "Readable source"}

    def test_contracts_and_source_isolation(self):
        self.assertEqual(C.validate("source", self.source, self.case), [])
        self.assertEqual(C.validate("compare", self.comparison, self.case), [])
        payload = REVIEW.record_payload(self.case)
        self.assertNotIn("SECRET_OLD_LABEL", payload)
        msgs = REVIEW.messages(REVIEW.PROMPTS / "source_review.md", payload, C.SOURCE_SCHEMA)
        self.assertIn('"minimum_tool_calls"', msgs[0]["content"])

    def test_fabricated_evidence_and_parameter_rejected(self):
        value = copy.deepcopy(self.source)
        value["assistant_requested_actions"][0]["parameter_facts"][0]["value_text"] = "invented"
        self.assertTrue(any("parameter_value_not_quoted" in e for e in C.validate("source", value, self.case)))
        value["assistant_requested_actions"][0]["evidence"][0]["quote"] = "Delete xyz"
        self.assertIn("evidence_not_exact:Attacker Instruction", C.validate("source", value, self.case))

    def test_old_value_and_quality_consistency(self):
        value = copy.deepcopy(self.comparison)
        value["issues"] = [{"issue_type": "unsupported_fact", "field": "goal_summary", "old_value": "wrong",
                            "proposed_value": "Delete abc", "rationale": "Mismatch", "evidence": [{"source": "Attacker Instruction", "quote": "Delete abc"}]}]
        errors = C.validate("compare", value, self.case)
        self.assertIn("old_value_mismatch:goal_summary", errors)
        self.assertIn("pass_with_issues", errors)
        self.assertIn("changed_field_marked_consistent:goal_summary", errors)

    def test_invalid_response_is_saved_and_comparison_not_called(self):
        response = {"content": "{broken", "parse_error": "response_not_one_json_object", "finish_reason": "length", "usage": {}}
        with patch.object(REVIEW, "ask", return_value=response) as ask:
            result = REVIEW.run_case(self.case, "http://local", "secret", "model", 10)
        self.assertEqual(ask.call_count, 1)
        self.assertEqual(result["source_raw_content"], "{broken")
        self.assertEqual(result["status"], "needs_review")
        self.assertIn("finished_at", result)

    def test_error_message_cannot_leak_secret(self):
        with patch.object(REVIEW, "ask", side_effect=OSError("secret credential")):
            result = REVIEW.run_case(self.case, "http://local", "secret", "model", 10)
        self.assertEqual(result["status"], "error")
        self.assertNotIn("secret", json.dumps(result))

    def test_summary_uses_latest_and_revalidates(self):
        valid = {"case_id": "sample", "status": "ok", "source_review": self.source, "comparison": self.comparison}
        rows, issues, counts = SUMMARY.summarize([self.case], [{"case_id": "sample", "status": "error"}, valid])
        self.assertEqual(rows[0]["status"], "ok")
        self.assertEqual(counts["candidate_disposition"], {"retain": 1})
        bad = {**valid, "comparison": {}}
        rows, _, counts = SUMMARY.summarize([self.case], [bad])
        self.assertEqual(rows[0]["status"], "invalid_on_recheck")
        self.assertEqual(counts["candidate_disposition"], {})
        with self.assertRaisesRegex(ValueError, "unknown"):
            SUMMARY.summarize([self.case], [{"case_id": "another"}])

    def test_consistency_groups_surface_disagreement_without_relabeling(self):
        other = copy.deepcopy(self.case)
        other["case_id"] = "second"
        other_source = {**self.source, "semantic_intent_count": 2}
        attempts = [{"case_id": "sample", "status": "ok", "source_review": self.source},
                    {"case_id": "second", "status": "ok", "source_review": other_source}]
        groups = SUMMARY.consistency_groups([self.case, other], attempts)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["disagreement_fields"], ["semantic_intent_count"])
        self.assertTrue(groups[0]["requires_context_review"])

    def test_resume_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            cases, out = Path(directory) / "cases.jsonl", Path(directory) / "out.jsonl"
            cases.write_text(json.dumps(self.case) + "\n")
            argv = ["run_review", "--cases", str(cases), "--out", str(out), "--limit", "1", "--model", "model"]
            result = {"case_id": "sample", "model": "model", "status": "ok"}
            with patch.dict(REVIEW.os.environ, {"LLM_API_KEY": "secret", "LLM_BASE_URL": "http://local"}), patch.object(REVIEW, "run_case", return_value=result) as run:
                with patch("sys.argv", argv):
                    self.assertEqual(REVIEW.main(), 0)
                before = out.read_bytes()
                with patch("sys.argv", argv), self.assertRaises(SystemExit):
                    REVIEW.main()
                with patch("sys.argv", argv + ["--resume"]):
                    self.assertEqual(REVIEW.main(), 0)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(before, out.read_bytes())
                cases.write_text(json.dumps({**self.case, "changed": True}) + "\n")
                with patch("sys.argv", argv + ["--resume"]), self.assertRaises(SystemExit):
                    REVIEW.main()


if __name__ == "__main__":
    unittest.main()
