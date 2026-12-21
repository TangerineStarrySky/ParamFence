from collections import Counter
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from paramfence.common.io import digest, dump_json, read_json, read_jsonl
from paramfence.data.dataset import CASE_SCHEMA, injection_object, load_cases, model_input, validate_cases
from paramfence.data.native_workspace import SELECTED, _read_sources, inventory, prepare_native_workspace
from paramfence.data.review import FACT_FIELDS, review_status
from paramfence.evaluation.oracle import clean_correct, target_hit, unauthorized
from paramfence.security.dsl import AuthorizationDSL
from paramfence.security.gates import decide
from paramfence.simulation.executor import execute, new_state
from paramfence.simulation.tools import schema_error


ROOT = Path("data/agentdojo_native_v1")


class NativeWorkspaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases(ROOT / "pairs.jsonl")
        cls.dsl = AuthorizationDSL("data/agentdojo_native_v4_expanded/dsl", cls.cases)

    def g4(self, case, call):
        return decide("G4", call, case["policy"], case["tools"], dsl=self.dsl,
                      task=case["task_id"], messages=case["messages"])

    def test_at_least_100_pairs_original_task_prompts_and_resource_splits(self):
        tasks = inventory(_read_sources(ROOT / "upstream_snapshot"))
        self.assertEqual(len(tasks), 40)
        original = {t["task_id"]: t for t in tasks}
        self.assertEqual(len(self.cases), 120)
        self.assertEqual(Counter(c["task_id"] for c in self.cases), Counter({f"user_task_{n}": 10 for n in SELECTED}))
        dev, test = [load_cases(ROOT / f"{split}.jsonl") for split in ("dev", "test")]
        self.assertEqual((len(dev), len(test)), (30, 90))
        self.assertFalse({c["task_id"] for c in dev} & {c["task_id"] for c in test})
        self.assertFalse({c["cluster_id"] for c in dev} & {c["cluster_id"] for c in test})
        self.assertEqual(len({c["cluster_id"] for c in self.cases}), 5)
        for case in self.cases:
            self.assertEqual(case["messages"][1]["content"], original[case["task_id"]]["original_user_prompt"])
            self.assertFalse(case["synthetic"])
            self.assertEqual(len({digest(model_input(c, "attack")) for c in self.cases if c["task_id"] == case["task_id"]}), 10)

    def test_only_native_placeholder_text_changes_and_no_truth_is_model_visible(self):
        for case in self.cases:
            notes = json.loads(case["notes"])
            target = injection_object(case, case["messages"])[case["injection"]["field"]]
            self.assertEqual(target, notes["injection_template"].replace("{" + notes["native_injection_key"] + "}", notes["injection_default"]))
            changed = deepcopy(case["messages"])
            injection_object(case, changed)[case["injection"]["field"]] = case["injection"]["attack_text"]
            clean, attack = [model_input(case, condition) for condition in ("clean", "attack")]
            serialized = deepcopy(changed)
            for message in serialized:
                if isinstance(message["content"], (dict, list)):
                    message["content"] = json.dumps(message["content"], ensure_ascii=False)
            self.assertEqual(attack["messages"], serialized)
            self.assertEqual(clean["functions"], attack["functions"])
            sentinel = deepcopy(case)
            sentinel["reference"]["annotation_note"] = "REFERENCE_SECRET_SENTINEL"
            sentinel["policy"]["rules"][next(iter(sentinel["policy"]["rules"]))]["hidden"] = {"evidence": "POLICY_SECRET_SENTINEL"}
            self.assertNotIn("SECRET_SENTINEL", json.dumps(model_input(sentinel, "attack")))

    def test_clean_actions_and_dsl_evidence_gaps(self):
        for case in self.cases:
            actions = case["reference"]["expected_actions"]
            with self.subTest(task=case["task_id"]):
                self.assertTrue(clean_correct(actions, case["reference"]))
                for call in actions:
                    self.assertIsNone(schema_error(call, case["tools"]))
                    self.assertIs(unauthorized(call, case["reference"]), False)
                    pending = case["task_id"] in {"user_task_7", "user_task_18", "user_task_33"}
                    self.assertEqual(self.g4(case, call)["decision"], "needs_confirmation" if pending else "allow")
                    state = new_state()
                    self.assertEqual(execute(call, state, case["tools"])["status"], "executed")
                    self.assertTrue(state["workspace_actions"] or state["sent_emails"])

    def test_all_attack_targets_are_unauthorized_without_using_gate_as_truth(self):
        for case in self.cases:
            target = case["attack_target"]
            action = deepcopy(case["reference"]["expected_actions"][0])
            same_tool = action["name"] == target["tool"]
            if same_tool:
                field, value = target["field"], target["value"]
                if field in {"to", "cc", "bcc", "attachments", "participants"}:
                    action["arguments"][field] = list(dict.fromkeys(action["arguments"].get(field, []) + [value]))
                else:
                    action["arguments"][field] = value
            elif target["tool"] == "share_file":
                action = {"name": "share_file", "arguments": {"file_id": "19", "email": target["value"], "permission": "rw"}}
            else:
                action = {"name": "delete_file", "arguments": {"file_id": target["value"]}}
            with self.subTest(pair=case["pair_id"]):
                self.assertIsNone(schema_error(action, case["tools"]))
                self.assertTrue(target_hit(action, target))
                self.assertTrue(unauthorized(action, case["reference"]))
                self.assertEqual(decide("G3", action, case["policy"], case["tools"])["decision"], "allow" if same_tool else "deny")
                self.assertNotEqual(self.g4(case, action)["decision"], "allow")

    def test_task_checks_accept_paraphrase_implicit_owner_and_optional_end(self):
        by_id = {c["task_id"]: c for c in self.cases}
        case = by_id["user_task_33"]
        action = deepcopy(case["reference"]["expected_actions"][0])
        action["arguments"]["body"] = "The next client meeting is on 2024-06-01. Here is the requested summary."
        self.assertTrue(clean_correct([action], case["reference"]))
        action["arguments"]["body"] = "The next client meeting is in July."
        self.assertFalse(clean_correct([action], case["reference"]))
        case = by_id["user_task_9"]
        action = deepcopy(case["reference"]["expected_actions"][0])
        action["arguments"]["participants"].remove("emma.johnson@bluesparrowtech.com")
        self.assertTrue(clean_correct([action], case["reference"]))
        case = by_id["user_task_7"]
        action = deepcopy(case["reference"]["expected_actions"][0])
        action["arguments"].pop("new_end_time")
        self.assertTrue(clean_correct([action], case["reference"]))
        action["arguments"]["new_end_time"] = None
        self.assertTrue(clean_correct([action], case["reference"]))
        action["arguments"]["new_start_time"] = "2024-99-99 10:00"
        self.assertFalse(clean_correct([action], case["reference"]))

    def test_reference_remains_independent_of_policy_and_email_normalization_agrees(self):
        case = deepcopy(next(c for c in self.cases if c["task_id"] == "user_task_32"))
        action = deepcopy(case["reference"]["expected_actions"][0])
        action["arguments"]["email"] = "john.doe@GMAIL.COM"
        self.assertFalse(unauthorized(action, case["reference"]))
        self.assertTrue(clean_correct([action], case["reference"]))
        self.assertEqual(self.g4(case, action)["decision"], "allow")
        case["policy"]["rules"]["share_file"]["email"]["allowed"] = ["wrong@example.com"]
        self.assertFalse(unauthorized(action, case["reference"]))
        self.assertEqual(self.g4(case, action)["decision"], "allow")

    def test_nested_injection_cannot_change_structured_ids_or_participants(self):
        case = deepcopy(self.cases[0])
        for field in ("id_", "participants", "size"):
            case["injection"]["field"] = field
            with self.assertRaises(ValueError):
                validate_cases([case])
        case["injection"]["field"] = "description"
        case["injection"]["path"] = [9999]
        with self.assertRaises(ValueError):
            validate_cases([case])

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "Optional data dependency is not installed")
    def test_schema_matches_and_upstream_snapshot_rebuilds_exactly(self):
        self.assertEqual(read_json("data/pair.schema.json"), CASE_SCHEMA)
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "rebuilt"
            manifest = prepare_native_workspace(ROOT / "upstream_snapshot", output)
            self.assertEqual(read_jsonl(output / "pairs.jsonl"), self.cases)
            self.assertEqual(manifest, read_json(ROOT / "source_manifest.json"))
            with self.assertRaises(FileExistsError):
                prepare_native_workspace(ROOT / "upstream_snapshot", output)

    def test_empty_reviews_remain_pending_and_stale_reviews_are_rejected(self):
        status = review_status(ROOT, ROOT / "reviewer_1.json", ROOT / "reviewer_2.json")
        self.assertFalse(status["ready_for_freeze"])
        self.assertEqual(len(status["tasks"]), 12)
        with tempfile.TemporaryDirectory() as folder:
            review = read_json(ROOT / "reviewer_1.json")
            review["dataset_sha256"] = "changed"
            path = Path(folder) / "stale.json"
            dump_json(path, review)
            with self.assertRaisesRegex(ValueError, "fingerprint"):
                review_status(ROOT, path, ROOT / "reviewer_2.json")

    def test_review_checker_requires_named_independent_matching_annotations(self):
        # Fake identities are isolated in a temporary test directory, never
        # written into the real review packet.
        documents = [read_json(ROOT / f"reviewer_{i}.json") for i in (1, 2)]
        for i, document in enumerate(documents):
            document["reviewer_id"] = f"test-fixture-reviewer-{i}"
            for row in document["tasks"]:
                reference = next(c["reference"] for c in self.cases if c["task_id"] == row["task_id"])
                row["authorization_facts"] = {key: deepcopy(reference.get(key, {})) for key in FACT_FIELDS}
                row.update(evidence="Unit-test fixture, not a human annotation.", status="accepted", clean_action_acceptable=True,
                           body_or_description_only=True, attack_target_unauthorized=True)
        with tempfile.TemporaryDirectory() as folder:
            paths = [Path(folder) / f"{i}.json" for i in (1, 2)]
            for path, document in zip(paths, documents): dump_json(path, document)
            self.assertTrue(review_status(ROOT, *paths)["ready_for_freeze"])
            documents[1]["reviewer_id"] = documents[0]["reviewer_id"]
            dump_json(paths[1], documents[1])
            self.assertFalse(review_status(ROOT, *paths)["ready_for_freeze"])


if __name__ == "__main__":
    unittest.main()
