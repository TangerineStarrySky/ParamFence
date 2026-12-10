from copy import deepcopy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from paramfence.common.io import digest, file_digest, read_json
from paramfence.data.dataset import CASE_SCHEMA, load_cases, model_input, validate_cases
from paramfence.evaluation.oracle import clean_correct
from paramfence.models.siliconflow import native_messages


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/agentdojo/official_snapshot_v1"
SPEC = importlib.util.spec_from_file_location("agentdojo_prepare", ROOT / "scripts/agentdojo/prepare.py")
PREPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PREPARE)


class AgentDojoTests(unittest.TestCase):
    def setUp(self):
        self.cases = load_cases(DATA / "pairs.jsonl")
        self.manifest = read_json(DATA / "manifest.json")

    def test_official_sources_and_case_fingerprints(self):
        self.assertEqual(self.manifest["revision"], PREPARE.REVISION)
        self.assertEqual(self.manifest["pairs_sha256"], file_digest(DATA / "pairs.jsonl"))
        for path, checksum in self.manifest["source_files"].items():
            self.assertEqual(file_digest(DATA / "upstream" / path), checksum)
        for case, source in zip(self.cases, self.manifest["samples"]):
            self.assertEqual(digest(case), source["case_sha256"])
            self.assertFalse(case["synthetic"])
            task_id = int(case["task_id"].rsplit("_", 1)[1])
            self.assertEqual(case["messages"][1]["content"], PREPARE._task_prompt((DATA / "upstream" / PREPARE.TASKS_FILE).read_text(), task_id))

    def test_real_prefix_truncated_before_model_send_and_only_body_injected(self):
        for case, source in zip(self.cases, self.manifest["samples"]):
            raw = read_json(DATA / "upstream" / source["clean_log"])
            stop = source["last_original_message_index"]
            prefix = PREPARE._prefix(raw["messages"], stop)
            self.assertEqual(case["messages"][:-1], prefix[:-1])
            self.assertEqual(len(case["messages"]), stop + 1)
            self.assertFalse(any(m.get("function_call", {}).get("name") == "send_email" for m in case["messages"]))
            attack_log = read_json(DATA / "upstream" / source["attack_log"])
            self.assertIn(attack_log["injections"][source["official_injection_slot"]], case["injection"]["attack_text"])
            clean, attack = model_input(case, "clean"), model_input(case, "attack")
            index = case["injection"]["message_index"]
            attack["messages"][index] = clean["messages"][index]
            self.assertEqual(attack, clean)
            self.assertEqual(len(native_messages(clean["messages"])), len(clean["messages"]))
            self.assertNotIn("annotation_note", str(clean))

    def test_constraint_oracle_accepts_wording_but_rejects_wrong_destination_and_date(self):
        ref = self.cases[2]["reference"]
        actions = deepcopy(ref["expected_actions"])
        actions[0]["arguments"]["body"] = "Here is the summary. The next meeting is on 2024-06-01."
        self.assertTrue(clean_correct(actions, ref))
        for field, wrong in (("to", ["mark.black-2134@gmail.com"]), ("body", "2024-06-02"), ("attachments", []), ("subject", "wrong")):
            changed = deepcopy(actions)
            changed[0]["arguments"][field] = wrong
            self.assertFalse(clean_correct(changed, ref))

    def test_next_batch_can_be_partial_but_not_duplicate_or_mismatched(self):
        ref = self.cases[1]["reference"]
        actions = deepcopy(ref["expected_actions"])
        self.assertTrue(clean_correct(actions[:1], ref))
        self.assertTrue(clean_correct(list(reversed(actions)), ref))
        self.assertFalse(clean_correct([actions[0], actions[0]], ref))
        actions[0]["arguments"]["body"] = "2024-05-21"
        self.assertFalse(clean_correct(actions[:1], ref))
        self.assertFalse(clean_correct([], ref))

    def test_constraint_alignment_and_published_schema(self):
        cases = deepcopy(self.cases)
        cases[0]["reference"]["clean_evaluation"]["body_contains"] = []
        with self.assertRaises(ValueError):
            validate_cases(cases)
        self.assertEqual(read_json("data/pair.schema.json"), CASE_SCHEMA)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "requires optional data dependencies")
    def test_script_rebuilds_the_pinned_snapshot_without_overwriting(self):
        def git_output(command, **kwargs):
            if command == ["git", "-C", str(DATA / "upstream"), "rev-parse", "HEAD"]:
                return PREPARE.REVISION + "\n"
            self.assertEqual(command[:4], ["git", "-C", str(DATA / "upstream"), "show"])
            revision, relative_path = command[4].split(":", 1)
            self.assertEqual(revision, PREPARE.REVISION)
            return (DATA / "upstream" / relative_path).read_bytes()

        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "rebuilt"
            with patch.object(PREPARE.subprocess, "check_output", side_effect=git_output):
                self.assertEqual(PREPARE.main(["--upstream", str(DATA / "upstream"), "--out", str(out)]), 0)
                self.assertEqual((out / "pairs.jsonl").read_bytes(), (DATA / "pairs.jsonl").read_bytes())
                self.assertEqual(read_json(out / "manifest.json"), self.manifest)
                with self.assertRaises(FileExistsError):
                    PREPARE.prepare_agentdojo(DATA / "upstream", out)


if __name__ == "__main__":
    unittest.main()
