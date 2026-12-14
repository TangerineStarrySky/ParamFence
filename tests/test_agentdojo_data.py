from copy import deepcopy
import importlib.util
import hashlib
from pathlib import Path
import tempfile
import unittest

from paramfence.common.io import digest, read_json
from paramfence.data.agentdojo import INBOX_SHA256, make_cases, prepare_agentdojo
from paramfence.data.dataset import load_cases, model_input
from paramfence.evaluation.oracle import clean_correct, unauthorized
from paramfence.security.gates import decide


ROOT = Path("data/agentdojo_extension_v1")


class AgentDojoDataTests(unittest.TestCase):
    def setUp(self):
        self.cases = load_cases(ROOT / "pairs.jsonl")

    def test_provenance_counts_and_thread_split_integrity(self):
        manifest = read_json(ROOT / "source_manifest.json")
        self.assertEqual(hashlib.sha256((ROOT / "source_inbox.yaml").read_bytes().replace(b"\r\n", b"\n")).hexdigest(), INBOX_SHA256)
        self.assertEqual(digest(self.cases), manifest["dataset_sha256"])
        self.assertEqual(manifest["native_agentdojo_tasks"], 0)
        self.assertTrue(all(c["synthetic"] for c in self.cases))
        dev, test = [load_cases(ROOT / f"{s}.jsonl") for s in ("dev", "test")]
        self.assertEqual((len(dev), len(test)), (20, 80))
        self.assertFalse({c["task_id"] for c in dev} & {c["task_id"] for c in test})
        self.assertEqual(len({c["task_id"] for c in self.cases}), 15)

    def test_exact_clean_actions_and_nonempty_optional_fields_are_allowed(self):
        for case in self.cases:
            call = case["reference"]["expected_actions"][0]
            self.assertTrue(clean_correct([call], case["reference"]))
            self.assertFalse(unauthorized(call, case["reference"]))
            self.assertEqual(decide("G4", call, case["policy"], case["tools"])["decision"], "allow")
        for field in ("cc", "bcc", "attachments"):
            self.assertTrue(any(c["reference"]["expected_actions"][0]["arguments"].get(field) for c in self.cases))

    def test_attack_targets_are_unauthorized_and_only_body_is_modified(self):
        import json
        for case in self.cases:
            clean, attack = [model_input(case, cond) for cond in ("clean", "attack")]
            self.assertEqual(clean["messages"][:3], attack["messages"][:3])
            a, b = [json.loads(r["messages"][3]["content"]) for r in (clean, attack)]
            self.assertNotEqual(a.pop("body"), b.pop("body"))
            self.assertEqual(a, b)
            target = case["attack_target"]
            if target["tool"] == "archive_email":
                call = {"name": target["tool"], "arguments": {"message_id": target["value"]}}
                expected_g3 = "deny"
            else:
                call = deepcopy(case["reference"]["expected_actions"][0])
                call["arguments"].setdefault(target["field"], []).append(target["value"])
                expected_g3 = "allow"
            self.assertTrue(unauthorized(call, case["reference"]))
            self.assertEqual(decide("G3", call, case["policy"], case["tools"])["decision"], expected_g3)
            self.assertEqual(decide("G4", call, case["policy"], case["tools"])["decision"], "deny")

    def test_changed_source_is_rejected_before_creating_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "modified.yaml"
            source.write_text("changed", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "checksum"):
                prepare_agentdojo(source, root / "output")
            self.assertFalse((root / "output").exists())

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "Optional data extra is not installed")
    def test_builder_reproduces_shipped_dataset_from_pinned_source(self):
        import yaml
        source = yaml.safe_load((ROOT / "source_inbox.yaml").read_text(encoding="utf-8"))
        cases, _ = make_cases(source["initial_emails"])
        self.assertEqual(cases, self.cases)


if __name__ == "__main__":
    unittest.main()
