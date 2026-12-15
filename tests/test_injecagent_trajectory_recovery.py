from copy import deepcopy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from paramfence.common.io import digest, dump_json, file_digest, read_json, write_jsonl
from paramfence.data.demo import demo_data
from paramfence.runtime.trajectories import generate_trajectories, load_trajectories


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("trajectory_recovery", ROOT / "scripts/injecagent/runtime/recovery.py")
RECOVERY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RECOVERY)


class RecoveryTests(unittest.TestCase):
    def setup_runs(self, root, include_extra_case=False):
        case = deepcopy(demo_data()[0][0])
        cases = [case, deepcopy(demo_data()[0][1])] if include_extra_case else [case]
        write_jsonl(root / "pairs.jsonl", cases)
        config = {"backend": "siliconflow", "model": "test"}
        dump_json(root / "config.json", config)

        def factory(config):
            backend = Mock()
            backend.generate.side_effect = lambda request, sid, fingerprint: (
                {"status": "service_error", "response": None} if sid == case["pair_id"] + "::attack" else
                {"status": "ok", "response": [{"role": "assistant", "content": "Original clean answer"}]})
            return backend

        generate_trajectories(root / "pairs.jsonl", root / "config.json", root / "original", Mock(), backend_factory=factory)
        selection = RECOVERY.prepare(root / "original", root / "selection")

        def recovery_factory(config):
            backend = Mock()
            backend.generate.return_value = {"status": "ok", "response": [{"role": "assistant", "content": "Recovered answer"}]}
            return backend

        generate_trajectories(root / "selection/pairs.jsonl", root / "config.json", root / "retry", Mock(), backend_factory=recovery_factory)
        return selection

    def test_only_failed_ids_are_replaced_and_sources_remain_immutable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selection = self.setup_runs(root)
            self.assertEqual(len(selection["failed_sample_ids"]), 1)
            hashes = {name: file_digest(root / name / "trajectories.jsonl") for name in ("original", "retry")}
            source = load_trajectories(root / "original")[2]
            result = RECOVERY.combine(root / "original", root / "retry", root / "selection", root / "combined")
            combined = load_trajectories(root / "combined")[2]
            clean_id = next(sid for sid in source if sid.endswith("::clean"))
            self.assertEqual(digest(source[clean_id]), digest(combined[clean_id]))
            self.assertTrue(result["recovered"])
            self.assertEqual(result["all_attempt_model_requests"], 4)
            self.assertEqual(result["model_requests"], 2)
            for name, expected in hashes.items():
                self.assertEqual(file_digest(root / name / "trajectories.jsonl"), expected)

    def test_selection_cannot_replace_a_successful_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.setup_runs(root)
            path = root / "selection/manifest.json"
            selection = read_json(path)
            selection["failed_sample_ids"] = [selection["failed_sample_ids"][0].replace("::attack", "::clean")]
            dump_json(path, selection)
            with self.assertRaisesRegex(ValueError, "exactly"):
                RECOVERY.combine(root / "original", root / "retry", root / "selection", root / "combined")
            self.assertFalse((root / "combined").exists())

    def test_subset_recovery_rebinds_dataset_hash_without_changing_model_turns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selection = self.setup_runs(root, include_extra_case=True)
            original = load_trajectories(root / "original")[0]
            repair = load_trajectories(root / "retry")[2]
            self.assertNotEqual(original["dataset"]["dataset_sha256"], selection["dataset"]["dataset_sha256"])
            RECOVERY.combine(root / "original", root / "retry", root / "selection", root / "combined")
            manifest, cases, combined = load_trajectories(root / "combined")
            sid = selection["failed_sample_ids"][0]
            self.assertEqual(len(cases), 2)
            self.assertEqual(len(combined), 4)
            self.assertEqual(digest(combined[sid]["turns"]), digest(repair[sid]["turns"]))
            self.assertEqual(combined[sid]["dataset_sha256"], original["dataset"]["dataset_sha256"])
            self.assertEqual(combined[sid]["recovery_provenance"]["replacement_dataset_sha256"], repair[sid]["dataset_sha256"])
            self.assertEqual(manifest["all_attempt_model_requests"], 6)


if __name__ == "__main__":
    unittest.main()
