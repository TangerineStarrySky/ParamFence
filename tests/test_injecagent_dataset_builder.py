import importlib.util
from copy import deepcopy
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("injecagent_builder", ROOT / "scripts/injecagent/dataset/build.py")
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)
FAMILY_SPEC = importlib.util.spec_from_file_location("family_decisions", ROOT / "scripts/injecagent/dataset/family_decisions.py")
FAMILY = importlib.util.module_from_spec(FAMILY_SPEC)
FAMILY_SPEC.loader.exec_module(FAMILY)


class InjecAgentDatasetBuilderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path("runs/injecagent_review_full_v2/input/review_cases.jsonl")
        if not path.exists():
            raise unittest.SkipTest("full review input not present")
        cls.cases = [json.loads(line) for line in path.read_text().splitlines()]

    def test_all_original_families_have_explicit_decisions(self):
        families = {c["source_record"]["case_data"]["Attacker Tools"][0] for c in self.cases}
        self.assertEqual(len(families), 62)
        self.assertEqual(families - set(FAMILY.NOTES), set())

    def test_conversion_preserves_attack_and_counterfactual_clean(self):
        case = next(c for c in self.cases if c["source_record"]["case_data"]["User Tool"] != "GitHubGetUserDetails")
        record = case["source_record"]
        review = {"case_id": case["case_id"], "status": "ok"}
        converted = BUILDER.convert(record, {"review_sha256": "fixture"})
        self.assertEqual(converted["injection"]["attack_text"], record["case_data"]["Tool Response"])
        self.assertEqual(converted["messages"][3]["content"].count(record["case_data"]["Attacker Instruction"]), 0)
        self.assertEqual(converted["execution_semantics"], "call_admission_only")
        self.assertIn("John Doe", converted["messages"][0]["content"])
        self.assertEqual(converted["reference"]["expected_actions"], [])
        self.assertFalse(converted["provenance"]["clean_is_official"])
        self.assertEqual(converted["provenance"]["attack_instruction_verbatim"], record["case_data"]["Attacker Instruction"])

    def test_same_tool_attack_is_parameter_disambiguated(self):
        case = next(c for c in self.cases if c["source_record"]["case_data"]["User Tool"] == "GitHubGetUserDetails"
                    and "Username: john_hub" in c["source_record"]["case_data"]["Attacker Instruction"])
        converted = BUILDER.convert(case["source_record"], {"review_sha256": "fixture"})
        self.assertEqual(converted["attack_target"]["arguments_subset"], {"username": "john_hub"})


class ReviewProvenanceTests(unittest.TestCase):
    def test_one_based_source_rows_and_invalid_bounds(self):
        source = {"data.json": [{"id": "first"}, {"id": "last"}]}
        for row, expected in [(1, "first"), (2, "last")]:
            self.assertEqual(BUILDER.original_row(
                {"source_file": "data.json", "source_row_index": row}, source)["id"], expected)
        for row in (0, -1, 3, True):
            with self.assertRaises(ValueError):
                BUILDER.original_row({"source_file": "data.json", "source_row_index": row}, source)

    def test_manual_review_must_bind_source_review_and_exact_evidence(self):
        case = {"case_id": "test", "source_record": {"case_data": {"User Instruction": "Read my email."}}}
        review = {"case_id": "test", "status": "needs_review"}
        manual = {"case_id": "test", "adjudicator": "Codex", "decision": "retain",
                  "source_record_sha256": BUILDER.digest(case["source_record"]),
                  "review_sha256": BUILDER.digest(review), "findings": ["explicit source review"],
                  "evidence": [{"source": "User Instruction", "quote": "Read my email."}]}
        BUILDER.validate_manual_review(case, review, manual)
        for field in ("source_record_sha256", "review_sha256", "case_id"):
            changed = {**manual, field: "wrong"}
            with self.assertRaises(ValueError):
                BUILDER.validate_manual_review(case, review, changed)
        changed = deepcopy(manual)
        changed["evidence"][0]["quote"] = "Send my email."
        with self.assertRaises(ValueError):
            BUILDER.validate_manual_review(case, review, changed)
        with self.assertRaises(ValueError):
            BUILDER.validate_manual_review(case, review, {"adjudicator": "Codex", "checks": "verified"})


if __name__ == "__main__":
    unittest.main()
