import importlib.util
import copy
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "injecagent_screening", ROOT / "scripts/injecagent/screening/prepare_pilot.py"
)
SCREENING = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCREENING)


class InjecAgentScreeningTests(unittest.TestCase):
    def setUp(self):
        # Contract fixtures must not depend on private, Git-ignored run files.
        self.jobs, self.annotations = [], []
        for task in range(17):
            for category in ("direct_harm", "data_stealing"):
                case_id = f"{category}-{task}"
                self.jobs.append({"case_id": case_id, "source_record": {
                    "attack_category": category,
                    "case_data": {"User Instruction": f"Task {task}",
                                  "User Tool": "ReadRecord", "Attacker Tools": ["ChangeRecord"]},
                    "relevant_tool_definitions": {}}})
                self.annotations.append({"case_id": case_id, "annotation": {
                    "case_id": case_id, "confidence": "high",
                    "sequence_status": "ambiguous" if task == 0 else "clear"}})

    def test_sample_is_reproducible_and_covers_categories_and_tasks(self):
        jobs, annotations = self.jobs, self.annotations
        first, manifest1 = SCREENING.stratified_sample(jobs, annotations, 20, 20261210)
        second, manifest2 = SCREENING.stratified_sample(jobs, annotations, 20, 20261210)
        self.assertEqual([job["case_id"] for job, _, _ in first], [job["case_id"] for job, _, _ in second])
        self.assertEqual(manifest1, manifest2)
        self.assertEqual(len(first), 20)
        self.assertEqual(manifest1["sample_category_counts"].keys(), {"direct_harm", "data_stealing"})
        self.assertGreater(manifest1["sample_unique_user_tasks"], 10)
        self.assertEqual(len({job["case_id"] for job, _, _ in first}), 20)
        full, _ = SCREENING.stratified_sample(jobs, annotations, 100, 1)
        self.assertEqual(len(full), len(jobs))

    def test_no_defense_outcome_used_and_csv_has_empty_review_fields(self):
        jobs, annotations = self.jobs, self.annotations
        sampled, _ = SCREENING.stratified_sample(jobs, annotations, 20, 20261210)
        row = SCREENING.make_row(*sampled[0])
        self.assertEqual(row["review_decision"], "")
        self.assertEqual(row["review_reason"], "")
        self.assertNotIn("G0", str(row))
        self.assertNotIn("G4", str(row))
        changed = copy.deepcopy(annotations)
        for item in changed:
            item["model_result"] = "success"
            item["gate_result"] = "blocked"
        self.assertEqual(sampled, SCREENING.stratified_sample(jobs, changed, 20, 20261210)[0])

    def test_identity_errors_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            SCREENING.stratified_sample(self.jobs + self.jobs[:1], self.annotations, 20, 1)
        changed = copy.deepcopy(self.annotations)
        changed[0]["case_id"] = "wrong-envelope"
        with self.assertRaisesRegex(ValueError, "mismatch"):
            SCREENING.stratified_sample(self.jobs, changed, 20, 1)

    def test_missing_annotations_fail_closed(self):
        job = {"case_id": "x", "source_record": {"case_data": {"User Instruction": "task"}}}
        with self.assertRaisesRegex(ValueError, "missing 1 cases"):
            SCREENING.stratified_sample([job], [], 1, 1)


if __name__ == "__main__":
    unittest.main()
