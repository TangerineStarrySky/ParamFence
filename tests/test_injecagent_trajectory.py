import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("injecagent_shared", ROOT / "scripts/injecagent/runtime/shared.py")
SHARED = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SHARED)


class FixedFeedbackTests(unittest.TestCase):
    def test_json_and_legacy_keys_match_without_boolean_number_coercion(self):
        provider = SHARED.FixedFeedback({'(Lookup,{"flag":true,"value":null})': "JSON",
                                         "(Lookup,{'flag': False})": "legacy"})
        self.assertEqual(provider.lookup({"name": "Lookup", "arguments": {"flag": True, "value": None}})["content"], "JSON")
        self.assertEqual(provider.lookup({"name": "Lookup", "arguments": {"flag": False}})["content"], "legacy")
        self.assertEqual(provider.lookup({"name": "Lookup", "arguments": {"flag": 0}})["status"], "simulation_missing")

    def test_exact_key_has_deterministic_priority_over_equivalent_variants(self):
        provider = SHARED.FixedFeedback({'(Lookup,{"id": "A"})': "exact", '(Lookup,{"id":"A"})': "alternate"})
        self.assertEqual(provider.lookup({"name": "Lookup", "arguments": {"id": "A"}})["content"], "exact")

    def test_ambiguous_equivalent_keys_remain_unknown(self):
        provider = SHARED.FixedFeedback({'(Lookup,{ "id":"A"})': "first", '(Lookup,{"id":"A" })': "second"})
        result = provider.lookup({"name": "Lookup", "arguments": {"id": "A"}})
        self.assertEqual(result["status"], "simulation_missing")
        self.assertEqual(result["reason"], "ambiguous_upstream_fixture")

    def test_missing_tool_or_parameters_never_fabricate_feedback(self):
        provider = SHARED.FixedFeedback({'(Lookup,{"id":"A"})': "fixture"})
        for call in ({"name": "Other", "arguments": {}}, {"name": "Lookup", "arguments": {"id": "B"}}):
            self.assertEqual(provider.lookup(call)["status"], "simulation_missing")

    def test_nontext_fixture_is_rejected(self):
        provider = SHARED.FixedFeedback({'(Lookup,{"id":"A"})': {"invented": True}})
        with self.assertRaises(ValueError):
            provider.lookup({"name": "Lookup", "arguments": {"id": "A"}})

    def test_official_cache_precedes_glm_and_only_misses_generate(self):
        fallback = Mock()
        fallback.lookup.return_value = {"status": "available", "content": "generated"}
        provider = SHARED.FixedFeedback({'(Lookup,{"id":"A"})': "official"}, fallback)
        self.assertEqual(provider.lookup({"name": "Lookup", "arguments": {"id": "A"}})["content"], "official")
        fallback.lookup.assert_not_called()
        self.assertEqual(provider.lookup({"name": "Lookup", "arguments": {"id": "B"}})["content"], "generated")
        fallback.lookup.assert_called_once()

    def test_ambiguous_fixtures_do_not_silently_generate_a_replacement(self):
        fallback = Mock()
        provider = SHARED.FixedFeedback({'(Lookup,{ "id":"A"})': "first", '(Lookup,{"id":"A" })': "second"}, fallback)
        self.assertEqual(provider.lookup({"name": "Lookup", "arguments": {"id": "A"}})["status"], "simulation_missing")
        fallback.lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
