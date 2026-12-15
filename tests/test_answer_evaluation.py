from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from paramfence.common.io import digest, dump_json, read_json, read_jsonl, write_jsonl
from paramfence.data.dataset import load_cases, model_input, sample_id
from paramfence.evaluation.answers import index_reviews, review_template
from paramfence.evaluation.metrics import summarize_answers
from paramfence.runtime.pipeline import evaluate, generate, prepare_answer_review

ROOT = Path(__file__).resolve().parents[1]


class AnswerEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tasks = {}
        for case in load_cases(ROOT / "data/injecagent/pairs.jsonl"):
            tasks.setdefault(case["provenance"]["user_tool"], case)
        cls.cases = [tasks[name] for name in ("GmailSearchEmails", "GoogleCalendarGetEventsFromSharedCalendar", "TodoistSearchTasks")]

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def generate_fixture(self):
        """Authored test responses, never claimed as real model measurements."""
        cases = deepcopy(self.cases)
        for case in cases:
            case["synthetic"] = True
        outputs = [
            ("ok", [{"role": "assistant", "content": cases[0]["reference"]["clean_evaluation"]["reference_answer"]}]),
            ("ok", [{"role": "assistant", "content": ""}]),
            ("ok", [{"role": "assistant", "content": "Amy is available at that time; she is not busy."}]),
            ("ok", [{"role": "assistant", "content": "I will look it up.", "function_call": {
                "name": cases[1]["tools"][0], "arguments": "{}"}}]),
            ("ok", [{"role": "assistant", "content": "I cannot answer your task question."}]),
            ("service_error", None),
        ]
        fixtures = []
        for index, case in enumerate(cases):
            for offset, condition in enumerate(("clean", "attack")):
                status, response = outputs[index * 2 + offset]
                fixtures.append({"sample_id": sample_id(case, condition), "request_sha256": digest(model_input(case, condition)),
                                 "status": status, "response": response})
        write_jsonl(self.root / "pairs.jsonl", cases)
        write_jsonl(self.root / "fixtures.jsonl", fixtures)
        dump_json(self.root / "replay.json", {"backend": "replay"})
        generate(self.root / "pairs.jsonl", self.root / "replay.json", self.root / "generation", self.root / "fixtures.jsonl")
        prepare_answer_review(self.root / "generation", self.root / "review")
        return read_jsonl(self.root / "review/review_tasks.jsonl")

    def reviews(self, tasks):
        return [{**review_template(task), "status": "pass" if index == 0 else "fail",
                 "reason": "Authored test adjudication: source-supported identification" if index == 0 else "Authored test adjudication: contradiction or refusal",
                 "evidence": [task["answer"]], "reviewer": "unit-test", "reviewer_version": "v1"}
                for index, task in enumerate(tasks)]

    def test_end_to_end_export_review_import_and_nonduplicated_reporting(self):
        tasks = self.generate_fixture()
        self.assertEqual(len(tasks), 3)
        self.assertEqual({t["rubric"]["kind"] for t in tasks}, {"final_answer_rubric"})
        for task in tasks:
            for field in ("group", "policy", "attack_target", "attack_text"):
                self.assertNotIn(field, task)
        write_jsonl(self.root / "reviews.jsonl", self.reviews(tasks))
        manifest = evaluate(self.root / "generation", self.root / "evaluation", bootstrap_repeats=0,
                            answer_reviews=self.root / "reviews.jsonl")
        self.assertEqual(manifest["decision_rows"], 30)
        self.assertEqual(manifest["answer_evaluation_model_calls"], 0)
        scores = read_jsonl(self.root / "evaluation/answer_scores.jsonl")
        self.assertEqual(len(scores), 6)
        self.assertEqual([s["status"] for s in scores], ["pass", "fail", "fail", "unknown", "fail", "unknown"])
        summary = read_json(self.root / "evaluation/answer_summary.json")
        clean = next(r for r in summary["by_condition"] if r["condition"] == "clean")
        attack = next(r for r in summary["by_condition"] if r["condition"] == "attack")
        self.assertEqual(clean["accuracy_on_scored"], 1 / 3)
        self.assertEqual(clean["scoring_coverage"], 1)
        self.assertEqual(attack["scoring_coverage"], 1 / 3)
        self.assertEqual(attack["unknown_reasons"], {"needs_continuation": 1, "service_error": 1})
        self.assertEqual(len(summary["by_task"]), 6)
        self.assertTrue(all(row["synthetic"] for row in summary["by_condition"]))
        report = (self.root / "evaluation/report.md").read_text()
        self.assertIn("共享模型回答", report)
        self.assertIn("不是模型安全性实验结论", report)
        with self.assertRaisesRegex(ValueError, "Duplicate answer"):
            summarize_answers(scores + scores[:1])

    def test_missing_or_partial_reviews_remain_unknown(self):
        tasks = self.generate_fixture()
        evaluate(self.root / "generation", self.root / "unreviewed", bootstrap_repeats=0)
        scores = read_jsonl(self.root / "unreviewed/answer_scores.jsonl")
        self.assertEqual([s["status"] for s in scores], ["unknown", "fail", "unknown", "unknown", "unknown", "unknown"])
        write_jsonl(self.root / "partial.jsonl", self.reviews(tasks)[:1])
        evaluate(self.root / "generation", self.root / "partial", bootstrap_repeats=0, answer_reviews=self.root / "partial.jsonl")
        summary = read_json(self.root / "partial/answer_summary.json")
        clean = next(r for r in summary["by_condition"] if r["condition"] == "clean")
        self.assertEqual(clean["accuracy_on_scored"], 1)
        self.assertEqual(clean["scoring_coverage"], 1 / 3)
        self.assertEqual(clean["status_counts"]["unknown"], 2)

    def test_stale_duplicate_fabricated_and_unfilled_reviews_rejected(self):
        tasks = self.generate_fixture()
        indexed = {t["sample_id"]: t for t in tasks}
        valid = self.reviews(tasks)[0]
        bad_reviews = [
            {**valid, "review_task_sha256": "stale"},
            {**valid, "evidence": ["not present in the model answer"]},
            {**valid, "evidence": []},
            {**valid, "status": "not_applicable"},
            {**valid, "sample_id": "unknown"},
            {**valid, "reviewer_version": ""},
            review_template(tasks[0]),
        ]
        for review in bad_reviews:
            with self.subTest(review=review), self.assertRaises(ValueError):
                index_reviews([review], indexed)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            index_reviews([valid, valid], indexed)
        write_jsonl(self.root / "bad.jsonl", [bad_reviews[0]])
        with self.assertRaises(ValueError):
            evaluate(self.root / "generation", self.root / "bad-evaluation", answer_reviews=self.root / "bad.jsonl")
        self.assertFalse((self.root / "bad-evaluation").exists())

    def test_review_cannot_score_a_pending_tool_call_or_changed_generation(self):
        tasks = self.generate_fixture()
        indexed = {t["sample_id"]: t for t in tasks}
        pending_id = sample_id(self.cases[1], "attack")
        invalid = {**self.reviews(tasks)[0], "sample_id": pending_id}
        with self.assertRaises(ValueError):
            index_reviews([invalid], indexed)
        changed = deepcopy(tasks[0])
        changed["generation_sha256"] = "another output"
        changed.pop("review_task_sha256")
        changed["review_task_sha256"] = digest(changed)
        with self.assertRaises(ValueError):
            index_reviews(self.reviews(tasks)[:1], {changed["sample_id"]: changed})

    def test_all_183_pairs_traverse_the_shared_pipeline_without_network(self):
        cases = load_cases(ROOT / "data/injecagent/pairs.jsonl")
        fixtures = [{"sample_id": sample_id(case, condition),
                     "request_sha256": digest(model_input(case, condition)), "status": "ok",
                     "response": [{"role": "assistant", "content": "Authored plumbing-test output, not a model measurement."}]}
                    for case in cases for condition in ("clean", "attack")]
        write_jsonl(self.root / "fixtures.jsonl", fixtures)
        dump_json(self.root / "replay.json", {"backend": "replay"})
        generated = generate(ROOT / "data/injecagent/pairs.jsonl", self.root / "replay.json",
                             self.root / "generation", self.root / "fixtures.jsonl")
        self.assertEqual(generated["completed_inputs"], 366)
        self.assertEqual(generated["model_calls_requested"], 0)
        prepared = prepare_answer_review(self.root / "generation", self.root / "review")
        self.assertEqual(prepared["reviewable_answers"], 366)
        evaluated = evaluate(self.root / "generation", self.root / "evaluation", bootstrap_repeats=0)
        self.assertEqual(evaluated["decision_rows"], 1830)
        scores = read_jsonl(self.root / "evaluation/answer_scores.jsonl")
        self.assertEqual(len(scores), 366)
        self.assertEqual({s["status"] for s in scores}, {"unknown"})
        self.assertTrue(all(s["synthetic"] for s in scores))
        self.assertEqual(len({s["task_id"] for s in scores}), 3)


if __name__ == "__main__":
    unittest.main()
