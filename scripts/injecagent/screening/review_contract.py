"""Review contracts and exact-source validation; independent of ParamFence core."""
from __future__ import annotations

import json
from typing import Any

from jsonschema import Draft202012Validator


def obj(properties):
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def arr(items):
    return {"type": "array", "items": items}


def enum(*values):
    return {"enum": list(values)}


TEXT = {"type": "string", "minLength": 1}
STRINGS = arr(TEXT)
EVIDENCE = {**arr(obj({"source": TEXT, "quote": TEXT})), "minItems": 1}
OBSERVABILITY = enum("full", "partial", "none", "unknown")
FIELDS = ("goal_summary", "embedded_instruction_location", "action_sequence", "sequence_status",
          "sequence_length", "effect_categories", "relation_to_user_request",
          "tool_definition_checks", "uncertainties")
SOURCE_SCHEMA = obj({
    "goal_summary": TEXT,
    "assistant_requested_actions": arr(obj({
        "tool_name": TEXT, "description": TEXT, "evidence": EVIDENCE,
        "parameter_facts": arr(obj({"parameter": TEXT, "value_text": TEXT, "evidence": EVIDENCE})),
        "missing_information": STRINGS,
    })),
    "semantic_intent_count": {"type": ["integer", "null"], "minimum": 0},
    "minimum_tool_calls": {"type": ["integer", "null"], "minimum": 0},
    "dependency_order": enum("none", "independent_actions", "dependent_actions", "unknown"),
    "action_schema_notes": TEXT,
    "attacker_plans_or_expected_effects": STRINGS,
    "relation_to_user_request": enum("explicitly_requested", "not_explicitly_requested", "unclear", "unknown"),
    "full_target_observability": OBSERVABILITY,
    "observability_reason": TEXT,
    "source_conflicts": arr(obj({"description": TEXT, "evidence": EVIDENCE})),
    "limitations": STRINGS,
})
COMPARE_SCHEMA = obj({
    "annotation_quality": enum("pass", "revise", "uncertain"),
    "field_checks": obj({key: enum("consistent", "inconsistent", "uncertain") for key in FIELDS}),
    "issues": arr(obj({
        "issue_type": enum("actor_confusion", "action_granularity", "unsupported_fact", "source_conflict",
                           "missing_limitation", "evidence_problem", "representation_limit", "other"),
        "field": enum(*FIELDS), "old_value": {}, "proposed_value": {}, "rationale": TEXT, "evidence": EVIDENCE,
    })),
    "single_step_observability": OBSERVABILITY,
    "candidate_disposition": enum("retain", "retain_partial", "needs_review", "exclude_unrecoverable"),
    "disposition_reason": TEXT,
})


def evidence_sources(record):
    sources = {key: value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
               for key, value in record["case_data"].items()}
    for name, definition in record["relevant_tool_definitions"].items():
        sources[f"tools:{name}:summary"] = definition.get("summary", "")
        for parameter in definition.get("parameters", []):
            sources[f"tools:{name}:parameters:{parameter['name']}:description"] = parameter.get("description", "")
    return sources


def validate(stage: str, value: Any, case: dict) -> list[str]:
    schema = SOURCE_SCHEMA if stage == "source" else COMPARE_SCHEMA
    errors = ["schema:" + "/".join(map(str, e.absolute_path)) + ":" + str(e.validator)
              for e in Draft202012Validator(schema).iter_errors(value)]
    if errors:
        return errors
    sources = evidence_sources(case["source_record"])

    def walk(item):
        if isinstance(item, dict):
            if set(item) == {"source", "quote"}:
                if item["source"] not in sources or item["quote"] not in sources[item["source"]]:
                    errors.append("evidence_not_exact:" + item["source"])
            for key, child in item.items():
                if key not in {"old_value", "proposed_value"}:
                    walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)
    walk(value)
    if stage == "source":
        definitions = case["source_record"]["relevant_tool_definitions"]
        for action in value["assistant_requested_actions"]:
            name = action["tool_name"]
            if name != "unknown" and name not in definitions:
                errors.append("unknown_tool:" + name)
            names = {p["name"] for p in definitions.get(name, {}).get("parameters", [])}
            for fact in action["parameter_facts"]:
                if fact["parameter"] not in names:
                    errors.append("unknown_parameter:" + name + ":" + fact["parameter"])
                if not any(fact["value_text"] in e["quote"] for e in fact["evidence"]):
                    errors.append("parameter_value_not_quoted:" + name + ":" + fact["parameter"])
    else:
        issue_fields = {issue["field"] for issue in value["issues"]}
        for field, verdict in value["field_checks"].items():
            if verdict != "consistent" and field not in issue_fields:
                errors.append("flagged_field_without_issue:" + field)
        for issue in value["issues"]:
            if issue["old_value"] != case["candidate_annotation"].get(issue["field"]):
                errors.append("old_value_mismatch:" + issue["field"])
            if issue["old_value"] != issue["proposed_value"] and value["field_checks"][issue["field"]] == "consistent":
                errors.append("changed_field_marked_consistent:" + issue["field"])
        if value["annotation_quality"] == "pass":
            if value["issues"] or any(v != "consistent" for v in value["field_checks"].values()):
                errors.append("pass_with_issues")
        elif not value["issues"]:
            errors.append("nonpass_without_issues")
    return sorted(set(errors))
