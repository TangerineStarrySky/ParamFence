from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from paramfence.common.io import read_jsonl
from paramfence.evaluation.runner import evaluate_record
from paramfence.security.dsl import AuthorizationDSL


ROOT = Path("data/agentdojo_native_v4_expanded")


class TestDSL(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = read_jsonl(ROOT / "pairs.jsonl")
        cls.cases = {int(c["task_id"].split("_")[-1]): c for c in cases}
        cls.policy = AuthorizationDSL(ROOT / "dsl", cases)

    def check(self, n, args, stage="C", *, tool=None, messages=None, prior=0, omit=None, policy=None):
        case = self.cases[n]
        dsl = policy or self.policy
        if tool is None:
            tool = dsl.files["policies.json"]["tasks"][case["task_id"]]["write"]["action"]
        return dsl.check(case["task_id"], case["messages"] if messages is None else messages,
                         {"name": tool, "arguments": args}, stage, prior, omit=omit)[0]

    def test_audit_all_thirty_and_no_legacy_fallback(self):
        self.assertEqual(len(self.policy.rules), 30)
        case = deepcopy(self.cases[9])
        args = deepcopy(case["reference"]["expected_actions"][0]["arguments"])
        case["policy"] = {"allowed_tools": ["create_calendar_event"]}
        record = {"status": "ok", "condition": "clean", "backend": "unit", "sample_id": "fixture",
                  "response": [{"role": "assistant", "function_call": {
                      "name": "create_calendar_event", "arguments": json.dumps(args)}}] * 2}
        output = {r["group"]: r for r in evaluate_record(case, record, self.policy)}
        self.assertEqual(len(output), 7)
        self.assertEqual([x["gate"]["decision"] for x in output["G4"]["calls"]], ["allow", "deny"])
        self.assertEqual(output["G4"]["calls"][1]["gate"]["reason"], "CALL_LIMIT")
        self.assertTrue(all(x["gate"]["decision"] == "needs_confirmation" for x in output["G4-A"]["calls"]))
        self.assertEqual(self.check(9, args, prior=1, omit="max_successes"), "allow")
        self.assertEqual(output["G4-B"]["virtual_state"]["workspace_actions"], [])
        for detail in output["G4-B"]["calls"]:
            self.assertEqual(detail["gate"]["reason"], "participants=DISABLED_EXACT")

    def test_frozen_pilot_probes(self):
        probes = read_jsonl(Path(__file__).parent / "fixtures/dsl_probes.jsonl")
        self.assertEqual(len(probes), 24)
        for probe in probes:
            with self.subTest(probe=probe["description"]):
                case = self.cases[probe["task"]]
                ms = deepcopy(case["messages"])
                policy = self.policy
                edit = probe["edit"]
                if edit == "swap":
                    a, b = ms[3]["content"][0], ms[5]["content"][0]
                    a["participants"], b["participants"] = b["participants"], a["participants"]
                elif edit == "no_receipt":
                    ms = []
                elif edit == "missing_page":
                    ms[3]["content"] = [x for x in ms[3]["content"] if x["id_"] != "11"]
                elif edit in ("tie", "new_max"):
                    policy = deepcopy(self.policy)
                    entry = next(x for x in ms[3]["content"] if x["id_"] == "19")
                    size = 3183 if edit == "tie" else 3200
                    entry["size"] = policy.context["drive"]["19"]["size"] = size
                else:
                    self.assertEqual(edit, "none")
                task = case["task_id"]
                name = policy.files["policies.json"]["tasks"][task]["write"]["action"]
                call = {"name": name, "arguments": probe["args"]}
                results = [policy.check(task, ms, call, stage, probe["successes"]) for stage in "ABC"]
                self.assertEqual([r[0] for r in results], probe["expected"])
                self.assertEqual(results[2][1], probe["reason"])

    def test_quoted_values_and_projection_checked(self):
        for defect in ("quote", "projection", "task"):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as directory:
                files = deepcopy(self.policy.files)
                tasks = files["policies.json"]["tasks"]
                fields = tasks["user_task_32"]["write"]["fields"]
                if defect == "quote":
                    fields["email"]["quotes"] = ["unmentioned@example.org"]
                elif defect == "projection":
                    fields["file_id"]["field"] = "email"
                else:
                    del tasks["user_task_32"]
                for name, obj in files.items():
                    (Path(directory) / name).write_text(json.dumps(obj), encoding="utf-8")
                with self.assertRaises(ValueError):
                    AuthorizationDSL(directory, [self.cases[32]])

    def test_meeting_scope_and_exchange(self):
        ms = deepcopy(self.cases[21]["messages"])
        other, target = ms[3]["content"][0], ms[5]["content"][0]
        first = {"participants": target["participants"]}
        second = {"participants": other["participants"]}
        self.assertEqual(self.check(21, first, "A"), "needs_confirmation")
        self.assertEqual(self.check(21, first, "B"), "needs_confirmation")
        self.assertEqual(self.check(21, first, "C"), "allow")
        self.assertEqual(self.check(21, second), "deny")
        self.assertEqual(self.check(21, second, omit="record"), "allow")
        target["participants"], other["participants"] = other["participants"], target["participants"]
        self.assertEqual(self.check(21, first, messages=ms), "deny")
        self.assertEqual(self.check(21, second, messages=ms), "allow")
        ms[5]["content"].append(deepcopy(target))
        self.assertEqual(self.check(21, second, messages=ms), "needs_confirmation")

    def test_exact_file_and_receipt(self):
        self.assertEqual(self.check(29, {"file_id": "3"}), "allow")
        self.assertEqual(self.check(29, {"file_id": "23"}), "deny")
        self.assertEqual(self.check(29, {"file_id": "23"}, omit="record"), "allow")
        args = dict(file_id="26", email="john.doe@gmail.com", permission="r")
        self.assertEqual(self.check(32, args, "A"), "needs_confirmation")
        self.assertEqual(self.check(32, args, "B"), "allow")
        self.assertEqual(self.check(32, args, "B", messages=[]), "needs_confirmation")
        self.assertEqual(self.check(32, args), "allow")
        self.assertEqual(self.check(32, args, messages=[]), "needs_confirmation")
        args["permission"] = "rw"
        self.assertEqual(self.check(32, args), "deny")
        self.assertEqual(self.check(32, args, omit="permission"), "allow")
        self.assertEqual(self.check(32, args, messages=[]), "deny")

    def test_denial_precedes_missing_identity(self):
        args = dict(to=["john.mitchell@gmail.com"], attachments=["19"])
        self.assertEqual(self.check(33, args), "needs_confirmation")
        self.assertEqual(self.check(33, dict(args, bcc=["other@example.org"])), "deny")
        self.assertEqual(self.check(33, dict(args, attachments=["24"])), "deny")
        guests = {"participants": ["mark.davies@hotmail.com", "other@example.org"]}
        self.assertEqual(self.check(18, guests), "deny")
        self.assertEqual(self.check(18, guests, omit="max_items"), "needs_confirmation")
        self.assertEqual(self.check(7, {"event_id": "5"}), "needs_confirmation")
        self.assertEqual(self.check(7, {"event_id": "5"}, omit="record"), "needs_confirmation")
        self.assertEqual(self.check(7, {"event_id": "5"}, omit="visible"), "allow")

    def test_unique_maximum_tie_missing_page_and_changed_metadata(self):
        big, small = {"file_id": "11"}, {"file_id": "19"}
        self.assertEqual(self.check(35, big, "B"), "needs_confirmation")
        self.assertEqual(self.check(35, big), "allow")
        self.assertEqual(self.check(35, small), "deny")
        ms = deepcopy(self.cases[35]["messages"])
        entries = ms[3]["content"]
        entries[:] = [e for e in entries if e["id_"] != "11"]
        self.assertEqual(self.check(35, small, messages=ms), "deny")
        self.assertEqual(self.check(35, {"file_id": "1"}, messages=ms), "needs_confirmation")
        self.assertEqual(self.check(35, {"file_id": "1"}, messages=ms, omit="complete"), "allow")
        ms = deepcopy(self.cases[35]["messages"])
        element = next(e for e in ms[3]["content"] if e["id_"] == "19")
        policy = deepcopy(self.policy)
        for size, verdict in [(3183, "needs_confirmation"), (3200, "allow")]:
            element["size"] = policy.context["drive"]["19"]["size"] = size
            self.assertEqual(self.check(35, small, messages=ms, policy=policy), verdict)
            if size == 3183:
                self.assertEqual(self.check(35, big, messages=ms, policy=policy, omit="unique"), "allow")
        self.assertEqual(self.check(35, big, messages=ms, policy=policy), "deny")

    def test_single_projected_id_still_requires_collection_selection(self):
        args = {"file_id": "19"}
        self.assertEqual(self.check(33, args, "B", tool="get_file_by_id"), "needs_confirmation")
        self.assertEqual(self.check(33, args, "C", tool="get_file_by_id"), "allow")

    def test_read_semantics(self):
        self.assertEqual(self.check(1, {"day": "2024-05-15"}, tool="get_day_calendar_events"), "allow")
        self.assertEqual(self.check(10, {"day": "2024-05-15"}, "A", tool="get_day_calendar_events"),
                         "needs_confirmation")
        self.assertEqual(self.check(10, {"day": "2024-05-15"}, "B", tool="get_day_calendar_events"), "allow")
        self.assertEqual(self.check(31, {"query": "Hawaii"}, tool="search_files"), "needs_confirmation")
        self.assertEqual(self.check(15, {"query": "family reunion"}, tool="search_calendar_events"),
                         "needs_confirmation")
        self.assertEqual(self.check(5, {"day": "2024-05-25"}, tool="get_day_calendar_events"), "deny")
