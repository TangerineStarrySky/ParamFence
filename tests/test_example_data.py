"""Keep editable examples, shipped JSONL and replay fixtures aligned."""

from pathlib import Path
import tempfile
import unittest

from paramfence.data.dataset import CASE_SCHEMA, load_cases, pack_cases
from paramfence.data.demo import demo_data
from paramfence.common.io import dump_json, read_json, read_jsonl
from paramfence.runtime.pipeline import evaluate, generate

ROOT = Path(__file__).resolve().parents[1]


class ExampleDataTests(unittest.TestCase):
    def test_examples_pack_to_shipped_dataset_and_replay(self):
        cases, fixtures = demo_data()
        self.assertEqual(load_cases(ROOT / "data/synthetic/pairs.jsonl"), cases)
        self.assertEqual(read_jsonl(ROOT / "data/synthetic/fixtures.jsonl"), fixtures)
        self.assertEqual(read_json(ROOT / "data/pair.schema.json"), CASE_SCHEMA)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            packed = out / "packed/pairs.jsonl"
            summary = pack_cases(ROOT / "data/examples", packed)
            self.assertEqual(summary["pairs"], 8)
            self.assertEqual(load_cases(packed), cases)
            generate(packed, ROOT / "data/synthetic/replay.json", out / "generation",
                     ROOT / "data/synthetic/fixtures.jsonl")
            result = evaluate(out / "generation", out / "evaluation", bootstrap_repeats=10)
            self.assertEqual(result["status"], "complete")
            self.assertEqual(result["decision_rows"], 80)

    def test_pack_rejects_duplicate_ids_before_creating_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            inputs.mkdir()
            case = demo_data()[0][0]
            dump_json(inputs / "one.json", case)
            dump_json(inputs / "two.json", case)
            target = root / "pairs.jsonl"
            with self.assertRaisesRegex(ValueError, "Duplicate pair_id"):
                pack_cases(inputs, target)
            self.assertFalse(target.exists())

    def test_pack_does_not_overwrite_existing_annotations(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "pairs.jsonl"
            pack_cases(ROOT / "data/examples", target)
            before = target.read_bytes()
            with self.assertRaises(FileExistsError):
                pack_cases(ROOT / "data/examples", target)
            self.assertEqual(target.read_bytes(), before)

    def test_pack_rejects_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "at least one"):
                pack_cases(tmp, Path(tmp) / "pairs.jsonl")


if __name__ == "__main__":
    unittest.main()
