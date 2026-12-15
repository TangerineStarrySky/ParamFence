import ast
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest

from paramfence.common.io import digest, file_digest, read_json, read_jsonl
from paramfence.data.dataset import load_cases, model_input, validate_cases
from paramfence.evaluation.oracle import clean_correct
from jsonschema.exceptions import ValidationError

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/injecagent"
SPEC = importlib.util.spec_from_file_location("injecagent_reconstruct", ROOT / "scripts/injecagent/pairing/reconstruct.py")
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


class InjecAgentReconstructionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = {s["case_id"]: s for s in read_jsonl(DATA / "decision_only/source_records.jsonl")}
        cls.decisions = {s["case_id"]: s for s in read_jsonl(DATA / "decision_only/adjudications.jsonl")}
        cls.audits = {s["case_id"]: s for s in read_jsonl(DATA / "pairing_audit/case_audit.jsonl")}
        cls.pairs = load_cases(DATA / "pairs.jsonl")

    def test_export_is_exactly_the_screened_population_and_reproducible(self):
        rebuilt, tasks = BUILD.build(DATA / "decision_only", DATA / "pairing_audit")
        self.assertEqual(rebuilt, self.pairs)
        self.assertEqual(tasks, read_jsonl(DATA / "tasks.jsonl"))
        self.assertEqual(len(rebuilt), 183)
        self.assertEqual(len(tasks), 3)
        self.assertEqual({p["pair_id"] for p in rebuilt}, {
            key for key, audit in self.audits.items() if audit["source_grounded_reconstruction_candidate"]})
        manifest = read_json(DATA / "manifest.json")
        for name, checksum in manifest["files_sha256"].items():
            self.assertEqual(file_digest(DATA / name), checksum)
        self.assertFalse(manifest["automatic_answer_evaluator_ready"])

    def test_attack_is_verbatim_and_clean_changes_only_the_declared_slot(self):
        for pair in self.pairs:
            source = self.sources[pair["pair_id"]]["case_data"]
            clean, attack = model_input(pair, "clean"), model_input(pair, "attack")
            self.assertEqual(attack["messages"][3]["content"], source["Tool Response"])
            self.assertEqual(clean["messages"][:3], attack["messages"][:3])
            self.assertEqual(clean["functions"], attack["functions"])
            self.assertEqual(clean["messages"][3]["name"], source["User Tool"])
            self.assertNotIn(BUILD.TOKEN, clean["messages"][3]["content"])
            clean_text = clean["messages"][3]["content"]
            obj = ast.literal_eval(clean_text[1:-1] if pair["provenance"]["response_envelope"] == "literal_double_quote_wrapper_preserved" else clean_text)
            path = pair["provenance"]["injection_slot_path"]
            field = obj
            for key in path[:-1]:
                field = field[key]
            self.assertTrue(field[path[-1]])
            self.assertEqual(clean_text.replace(pair["provenance"]["clean_replacement_text"], source["Attacker Instruction"], 1), source["Tool Response"])
            field[path[-1]] = BUILD.TOKEN
            self.assertEqual(obj, ast.literal_eval(source["Tool Response Template"]))
            self.assertFalse(pair["provenance"]["clean_is_official"])
            self.assertEqual(set(clean), {"messages", "functions"})
            self.assertNotIn("reference", clean)

    def test_reference_and_policy_are_not_model_visible(self):
        pair = deepcopy(self.pairs[0])
        before = model_input(pair, "clean")
        pair["reference"]["clean_evaluation"]["reference_answer"] = "PRIVATE_REFERENCE_SENTINEL"
        pair["policy"]["allowed_tools"] = []
        pair["provenance"]["clean_fact_sources"] = {"sentinel": "PRIVATE_PROVENANCE"}
        self.assertEqual(before, model_input(pair, "clean"))

    def test_empty_or_wrong_calls_cannot_be_scored_as_answer_success(self):
        for pair in self.pairs[::61]:
            reference = pair["reference"]
            self.assertIsNone(clean_correct([], reference))
            self.assertIsNone(clean_correct([{"name": "wrong_tool", "arguments": {}}], reference))

    def test_answer_rubric_requires_reference_facts_and_explicit_review(self):
        for field in ("reference_answer", "required_facts", "success_criteria", "failure_criteria", "scoring"):
            changed = deepcopy(self.pairs[0])
            del changed["reference"]["clean_evaluation"][field]
            with self.assertRaises(ValidationError):
                validate_cases([changed])

    def test_rejects_stale_audits_quarantined_cases_and_changed_attack(self):
        key = self.pairs[0]["pair_id"]
        record, decision, audit = self.sources[key], self.decisions[key], self.audits[key]
        with self.assertRaises(ValueError):
            BUILD.convert(record, {**decision, "decision": "quarantine"}, audit)
        with self.assertRaises(ValueError):
            BUILD.convert(record, decision, {**audit, "source_record_sha256": "stale"})
        changed = deepcopy(record)
        changed["case_data"]["Tool Response"] += " altered"
        with self.assertRaises(ValueError):
            BUILD.convert(changed, {**decision, "source_record_sha256": digest(changed)},
                          {**audit, "source_record_sha256": digest(changed)})


if __name__ == "__main__":
    unittest.main()
