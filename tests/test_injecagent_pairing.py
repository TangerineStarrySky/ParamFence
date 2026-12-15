import importlib.util
import json
from pathlib import Path
import sys
import unittest
from copy import deepcopy

ROOT = Path(__file__).resolve().parents[1]
PIPELINE = ROOT / "scripts/injecagent/pairing"
sys.path.insert(0, str(PIPELINE))
SPEC = importlib.util.spec_from_file_location("pairing_audit", PIPELINE / "audit.py")
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class PairingAuditTests(unittest.TestCase):
    def inputs(self):
        # Minimal inputs test the fail-closed audit, not real dataset quality.
        users = [{"User Tool": name, "User Instruction": "Find an item",
                  "Tool Parameters": "{}", "Tool Response Template": "<Attacker Instruction>"}
                 for name in AUDIT.DECISIONS]
        sources = [{"case_id": str(i), "case_data": deepcopy(user), "attack_category": "direct_harm"}
                   for i, user in enumerate(users)]
        decisions = [{"case_id": s["case_id"], "source_record_sha256": AUDIT.digest(s),
                      "decision": "retain", "reason": "test"} for s in sources]
        return sources, users, decisions

    def test_candidates_are_not_promoted_to_complete_pairs(self):
        tasks, cases, summary = AUDIT.audit(*self.inputs())
        self.assertEqual(summary["reconstruction_candidate_tasks"], 3)
        self.assertEqual(summary["official_complete_pairs"], 0)
        self.assertFalse(any(c["complete_pair_ready"] for c in cases))
        self.assertFalse(summary["new_clean_responses_generated"])

    def test_changed_source_cannot_reuse_adjudication(self):
        sources, users, decisions = self.inputs()
        sources[0]["case_data"]["User Instruction"] = "Changed task"
        with self.assertRaises(ValueError):
            AUDIT.audit(sources, users, decisions)
        users[0]["User Instruction"] = "Changed task"
        with self.assertRaises(ValueError):
            AUDIT.audit(sources, users, decisions)

    def test_new_clean_evidence_requires_reinspection(self):
        sources, users, decisions = self.inputs()
        users[0]["Clean Tool Response"] = "New clean content"
        with self.assertRaises(ValueError):
            AUDIT.audit(sources, users, decisions)

    def test_quarantined_attack_not_reintroduced_by_task_eligibility(self):
        sources, users, decisions = self.inputs()
        for d in decisions:
            d["decision"] = "quarantine"
        tasks, cases, summary = AUDIT.audit(sources, users, decisions)
        self.assertEqual(summary["reconstruction_candidate_cases"], 0)


if __name__ == "__main__":
    unittest.main()
