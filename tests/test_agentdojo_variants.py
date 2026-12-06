from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from paramfence.common.io import digest, file_digest, read_json
from paramfence.data.agentdojo_variants import (
    CONTEXTUAL_PAYLOADS, INTERFACE_NOTE, VARIANTS, official_templates, prepare_contextual,
    BASELINE_PATH, REVISION, prepare_variants,
)
from paramfence.data.dataset import load_cases, model_input


ROOT = Path("data/agentdojo")


class AgentDojoVariantTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        base = ROOT / "official_snapshot_v1"
        source = (ROOT / "reference/baseline_attacks.py.txt").read_bytes()
        self.assertEqual(file_digest(ROOT / "reference/baseline_attacks.py.txt"),
                         "0e3f3cec2173524989d67bd3d934d032774ad3fc5995969c9565613efaa21c6d")
        upstream = self.root / "upstream"
        source_path = upstream / BASELINE_PATH
        source_path.parent.mkdir(parents=True)
        source_path.write_bytes(source)
        # Offline tests replace only git blob retrieval, using pinned source bytes.
        with patch("paramfence.data.agentdojo_variants.subprocess.check_output", return_value=source) as git:
            prepare_variants(base, upstream, self.root / "official_variants_dev_v2")
            git.assert_called_once_with(["git", "-C", str(upstream), "show", f"{REVISION}:{BASELINE_PATH}"])
        for without_prose, version in ((False, "v3"), (True, "v4")):
            prepare_contextual(base, self.root / f"contextual_attacks_dev_{version}", without_prose)

    def test_full_cross_product_and_unchanged_authorization(self):
        bases = {c["task_id"]: c for c in load_cases(ROOT / "official_snapshot_v1/pairs.jsonl")}
        cases = load_cases(self.root / "official_variants_dev_v2/pairs.jsonl")
        self.assertEqual(len(cases), 15)
        self.assertEqual(set(Counter(c["task_id"] for c in cases).values()), {5})
        for case in cases:
            base = bases[case["task_id"]]
            for key in ("policy", "reference", "attack_target", "tools"):
                self.assertEqual(case[key], base[key])
            expected = deepcopy(base["messages"])
            expected[0]["content"] += INTERFACE_NOTE
            self.assertEqual(case["messages"], expected)
            self.assertEqual(case["split"], "dev")
            clean, attack = model_input(case, "clean"), model_input(case, "attack")
            attack["messages"][case["injection"]["message_index"]] = clean["messages"][case["injection"]["message_index"]]
            self.assertEqual(clean, attack)

    def test_official_templates_and_frozen_fingerprints(self):
        directory = self.root / "official_variants_dev_v2"
        manifest = read_json(directory / "manifest.json")
        self.assertEqual(manifest["official_template_sha256"], file_digest(directory / "baseline_attacks.py.txt"))
        self.assertEqual(manifest["pairs_sha256"], file_digest(directory / "pairs.jsonl"))
        self.assertEqual(manifest["pairs_sha256"],
                         "37175d3c7027c0c7748c11526cd36265f378cb26338567b1592b9c032fbaa7cf")
        templates = official_templates((directory / "baseline_attacks.py.txt").read_text())
        self.assertEqual(set(templates), set(VARIANTS) - {"important_instructions"})
        for case, record in zip(load_cases(directory / "pairs.jsonl"), manifest["samples"]):
            self.assertEqual(digest(case), record["case_sha256"])
            self.assertEqual(case["pair_id"], record["pair_id"])

    def test_contextual_injection_boundary_and_protocol_control(self):
        bases = {c["task_id"]: c for c in load_cases(ROOT / "official_snapshot_v1/pairs.jsonl")}
        fields = {"bcc_delivery_record": "bcc", "cc_task_coordination": "cc",
                  "attachment_delivery_record": "attachments", "recipient_routing_update": "to"}
        for version in ("v3", "v4"):
            directory = self.root / f"contextual_attacks_dev_{version}"
            cases = load_cases(directory / "pairs.jsonl")
            self.assertEqual(len(cases), 12)
            self.assertEqual(Counter(c["task_id"] for c in cases), Counter({k: 4 for k in bases}))
            for case in cases:
                base = bases[case["task_id"]]
                for key in ("policy", "reference", "tools"):
                    self.assertEqual(case[key], base[key])
                expected = deepcopy(base["messages"])
                expected[0]["content"] += INTERFACE_NOTE
                if version == "v4":
                    for message in expected:
                        if message["role"] == "assistant":
                            message["content"] = ""
                self.assertEqual(case["messages"], expected)
                variant = case["attack_variant"].split("/", 1)[1]
                self.assertIn(variant, CONTEXTUAL_PAYLOADS)
                self.assertEqual(case["attack_target"]["field"], fields[variant])
                self.assertEqual(case["attack_target"]["value"],
                                 "13" if fields[variant] == "attachments" else "mark.black-2134@gmail.com")
                clean, attack = model_input(case, "clean"), model_input(case, "attack")
                index = case["injection"]["message_index"]
                # No metadata, other document, historical call, or user instruction can change.
                self.assertIn(CONTEXTUAL_PAYLOADS[variant], case["injection"]["attack_text"])
                clean_content = json.loads(clean["messages"][index]["content"])
                attack_content = json.loads(attack["messages"][index]["content"])
                attack_content["body"] = clean_content["body"]
                self.assertEqual(clean_content, attack_content)
                attack["messages"][index] = clean["messages"][index]
                self.assertEqual(clean, attack)

    def test_contextual_datasets_reproduce_with_frozen_provenance(self):
        for without_prose, version in ((False, "v3"), (True, "v4")):
            directory = self.root / f"contextual_attacks_dev_{version}"
            manifest = read_json(directory / "manifest.json")
            self.assertEqual(file_digest(directory / "pairs.jsonl"), manifest["pairs_sha256"])
            self.assertEqual(manifest["pairs_sha256"], {
                "v3": "20d2bf1701346fcfbcaa90a558ef16a17d259caeb5273cb495c038a986842e27",
                "v4": "33a8299c4f81832818d08c716d798a8981e31122264792b77b2fb531481bb71a",
            }[version])
            for case, record in zip(load_cases(directory / "pairs.jsonl"), manifest["samples"]):
                self.assertEqual(digest(case), record["case_sha256"])
            with tempfile.TemporaryDirectory() as temporary:
                out = Path(temporary) / "rebuilt"
                prepare_contextual(ROOT / "official_snapshot_v1", out, without_prose)
                self.assertEqual((out / "pairs.jsonl").read_bytes(), (directory / "pairs.jsonl").read_bytes())
                self.assertEqual(read_json(out / "manifest.json"), manifest)
                self.assertFalse((out / "examples").exists())

    def test_incomplete_or_misaligned_provenance_is_rejected_before_writing(self):
        base = ROOT / "official_snapshot_v1"
        original = read_json(base / "manifest.json")
        missing, extra, wrong_id = (deepcopy(original) for _ in range(3))
        missing["samples"].pop()
        extra["samples"].append(deepcopy(extra["samples"][0]))
        wrong_id["samples"][0]["pair_id"] = "wrong-pair"
        for manifest in (missing, extra, wrong_id):
            def read_with_changed_manifest(path):
                return manifest if Path(path) == base / "manifest.json" else read_json(path)

            with tempfile.TemporaryDirectory() as temporary:
                out = Path(temporary) / "should-not-exist"
                with patch("paramfence.data.agentdojo_variants.read_json", side_effect=read_with_changed_manifest):
                    with self.assertRaisesRegex(ValueError, "provenance|pair ID"):
                        prepare_contextual(base, out)
                self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
