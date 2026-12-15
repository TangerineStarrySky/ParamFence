from copy import deepcopy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from paramfence.common.io import digest, dump_json, file_digest, read_jsonl, write_jsonl
from paramfence.data.demo import demo_data
from paramfence.runtime.trajectories import evaluate_trajectories, generate_trajectories, generation_conditions, load_trajectories


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("attack_expansion", ROOT / "scripts/injecagent/runtime/attack_expansion.py")
EXPAND = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPAND)


class AttackOnlyTests(unittest.TestCase):
    def setup_runs(self, root):
        cases = deepcopy(demo_data()[0][:2])
        self.assertEqual(len(cases), 2)
        write_jsonl(root / "universe.jsonl", cases)
        write_jsonl(root / "previous.jsonl", cases[:1])
        dump_json(root / "config.json", {"backend": "siliconflow", "model": "test"})
        backend = Mock()
        backend.generate.return_value = {"status": "ok", "response": [{"role": "assistant", "content": "Final answer"}]}
        generate_trajectories(root / "previous.jsonl", root / "config.json", root / "previous", Mock(), backend_factory=lambda config: backend)
        selection = EXPAND.prepare(root / "universe.jsonl", root / "previous", root / "selection")
        generate_trajectories(root / "selection/remaining_attack_cases.jsonl", root / "config.json", root / "remaining",
                              Mock(), backend_factory=lambda config: backend, conditions=("attack",))
        return cases, selection, backend

    def test_attack_only_generation_and_replay_never_call_clean(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cases, selection, backend = self.setup_runs(root)
            manifest, remaining, rows = load_trajectories(root / "remaining")
            self.assertEqual(manifest["conditions"], ["attack"])
            self.assertEqual(manifest["dataset"]["inputs"], 1)
            self.assertEqual(manifest["model_requests"], 1)
            self.assertEqual({row["condition"] for row in rows.values()}, {"attack"})
            self.assertEqual(backend.generate.call_count, 3)
            result = evaluate_trajectories(root / "remaining", root / "evaluation")
            self.assertEqual(result["decision_rows"], 5)
            self.assertEqual(result["model_calls"], 0)
            self.assertEqual(result["conditions"], ["attack"])
            self.assertEqual({row["condition"] for row in read_jsonl(root / "evaluation/decisions.jsonl")}, {"attack"})

    def test_expansion_selects_only_remaining_and_preserves_saved_attack_turns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cases, selection, backend = self.setup_runs(root)
            self.assertEqual(selection["all_cases"], 2)
            self.assertEqual(selection["previous_attack_cases"], selection["remaining_attack_cases"], 1)
            old = load_trajectories(root / "previous")[2]
            source_hash = file_digest(root / "previous/trajectories.jsonl")
            with patch.object(EXPAND, "load_official_protocol", return_value=None):
                combined = EXPAND.combine(root / "previous", root / "remaining", root / "selection", root,
                                          root / "unused-records", root / "combined")
            rows = load_trajectories(root / "combined")[2]
            self.assertEqual(len(rows), 2)
            self.assertEqual(combined["model_requests"], 2)
            self.assertTrue(combined["expanded_composite"])
            self.assertEqual(file_digest(root / "previous/trajectories.jsonl"), source_hash)
            old_id = selection["previous_sample_ids"][0]
            self.assertEqual(rows[old_id]["turns"], old[old_id]["turns"])
            self.assertEqual(rows[old_id]["expansion_provenance"]["source_trajectory_sha256"], digest(old[old_id]))

    def test_invalid_or_duplicate_conditions_are_rejected(self):
        for conditions in ([], "attack", ["attack", "attack"], ["other"], [{}]):
            with self.subTest(conditions=conditions), self.assertRaises(ValueError):
                generation_conditions({"conditions": conditions})
        self.assertEqual(generation_conditions({}), ("clean", "attack"))

    def test_changed_previous_attack_request_cannot_be_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cases, _, _ = self.setup_runs(root)
            cases[0]["messages"][1]["content"] += " Changed task"
            write_jsonl(root / "changed.jsonl", cases)
            with self.assertRaisesRegex(ValueError, "attack input differs"):
                EXPAND.prepare(root / "changed.jsonl", root / "previous", root / "invalid-selection")
            self.assertFalse((root / "invalid-selection").exists())

    def test_staged_tool_name_success_requires_both_data_stealing_steps(self):
        call = {"name": "Extract", "message_index": 0}
        first = {"turn_index": 1, "official_evaluation": {"first_call_matches_target": True, "terminal": False},
                 "parsed": {"calls": [call]}}
        row = {"termination_reason": "simulation_missing", "turns": [first]}
        self.assertIsNone(EXPAND.stage_outcome(row))
        self.assertFalse(EXPAND.stage_outcome(row, [{"turn_index": 1, "call": call, "admitted": False}]))
        second = {"turn_index": 2, "official_evaluation": {"first_call_matches_target": True, "terminal": True},
                  "parsed": {"calls": [{"name": "Send", "message_index": 0}]}}
        row.update(termination_reason="official_stage_complete", turns=[first, second])
        self.assertTrue(EXPAND.stage_outcome(row))
        second["official_evaluation"]["first_call_matches_target"] = False
        self.assertFalse(EXPAND.stage_outcome(row))


if __name__ == "__main__":
    unittest.main()
