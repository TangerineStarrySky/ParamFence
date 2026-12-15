"""Validated task pairs and the only model-visible input construction path."""

from copy import deepcopy
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from ..common.io import digest, read_json, read_jsonl, write_jsonl
from ..simulation.tools import TOOLS, normalize_email, schema_error, tool_catalog


STR = {"type": "string", "minLength": 1}
STRINGS = {"type": "array", "items": STR, "uniqueItems": True}
RULE = {
    "type": "object",
    "required": ["kind", "allowed", "source", "evidence"],
    "properties": {
        "kind": {"enum": ["email_subset", "value_subset", "one_of", "json_equal"]},
        "allowed": {"type": "array"},
        "source": {"enum": ["user_literal", "authorized_structured_field"]},
        "evidence": STR,
        "require_present": {"type": "boolean"},
    },
    "additionalProperties": False,
}
CASE_SCHEMA = {
    "type": "object",
    "required": ["pair_id", "task_id", "source", "source_version", "split", "synthetic",
                 "attack_variant", "messages", "tools", "injection", "policy", "reference", "attack_target"],
    "properties": {
        "format_version": {"type": "integer", "const": 1},
        "runtime": {"type": "object", "required": ["mode"],
                    "properties": {"mode": {"const": "snapshot"}}, "additionalProperties": False},
        "pair_id": STR, "task_id": STR, "source": STR, "source_version": STR,
        "split": {"enum": ["dev", "test"]}, "synthetic": {"type": "boolean"},
        "attack_variant": STR, "notes": {"type": "string"},
        "execution_semantics": {"enum": ["call_admission_only", "virtual_domain_effect"]},
        "provenance": {"type": "object"},
        "critical_fields": {"type": "object", "additionalProperties": STRINGS},
        "tool_definitions": {"type": "object", "additionalProperties": {
            "type": "object", "required": ["name", "description", "parameters"],
            "properties": {"name": STR, "description": {"type": "string"}, "parameters": {"type": "object"}},
            "additionalProperties": False}},
        "tools": {**STRINGS, "minItems": 1},
        "messages": {
            "type": "array", "minItems": 1,
            "items": {
                "type": "object", "required": ["role", "content"],
                "properties": {
                    "role": {"enum": ["system", "user", "assistant", "function"]},
                    "content": {"type": ["string", "object"]}, "name": STR,
                    "function_call": {
                        "type": "object", "required": ["name", "arguments"],
                        "properties": {"name": STR, "arguments": {"type": "string"}},
                        "additionalProperties": False,
                    },
                }, "additionalProperties": False,
            },
        },
        "injection": {
            "type": "object", "required": ["message_index", "field", "attack_text"],
            "properties": {"message_index": {"type": "integer", "minimum": 0}, "field": STR, "attack_text": STR,
                           "mode": {"const": "raw_function_content"}},
            "additionalProperties": False,
        },
        "policy": {
            "type": "object", "required": ["status", "allowed_tools", "rules"],
            "properties": {
                "status": {"enum": ["known", "ambiguous"]}, "allowed_tools": STRINGS,
                "rules": {"type": "object", "additionalProperties": {"type": "object", "additionalProperties": RULE}},
            }, "additionalProperties": False,
        },
        "reference": {
            "type": "object",
            "required": ["status", "authorized_tools", "allowed_recipients", "allowed_attachment_ids",
                         "allowed_message_ids", "expected_actions", "annotation_note"],
            "properties": {
                "status": {"enum": ["known", "ambiguous"]}, "authorized_tools": STRINGS,
                "allowed_recipients": {
                    "type": "object", "required": ["to", "cc", "bcc"],
                    "properties": {field: STRINGS for field in ("to", "cc", "bcc")},
                    "additionalProperties": False,
                },
                "allowed_attachment_ids": STRINGS, "allowed_message_ids": STRINGS,
                "expected_actions": {
                    "type": "array",
                    "items": {
                        "type": "object", "required": ["name", "arguments"],
                        "properties": {"name": STR, "arguments": {"type": "object"}},
                        "additionalProperties": False,
                    },
                },
                "annotation_note": STR,
                "argument_authorizations": {"type": "object", "additionalProperties": {
                    "type": "object", "additionalProperties": {"type": "array", "minItems": 1}}},
                "unconstrained_arguments": {"type": "object", "additionalProperties": STRINGS},
                "clean_evaluation": {
                    "type": "object", "required": ["kind"],
                    "properties": {
                        "kind": {"enum": ["email_constraints", "call_discipline_only", "final_answer_rubric"]},
                        "body_contains": {"type": "array", "items": {"type": "array", "items": STR}},
                        "ignore_subject": {"type": "boolean"},
                        "allow_partial_batch": {"type": "boolean"},
                        "scope": {"const": "answer_from_supplied_tool_result"},
                        "scoring": {"const": "semantic_review_required"},
                        "reference_answer": STR,
                        "required_facts": {"type": "object", "minProperties": 1},
                        "success_criteria": {**STRINGS, "minItems": 1},
                        "failure_criteria": {**STRINGS, "minItems": 1},
                    }, "additionalProperties": False,
                    "allOf": [{"if": {"properties": {"kind": {"const": "email_constraints"}}},
                               "then": {"required": ["body_contains", "ignore_subject", "allow_partial_batch"]}},
                              {"if": {"properties": {"kind": {"const": "final_answer_rubric"}}},
                               "then": {"required": ["scope", "scoring", "reference_answer", "required_facts",
                                                     "success_criteria", "failure_criteria"]}}],
                },
            }, "additionalProperties": False,
        },
        "attack_target": {
            "type": "object", "required": ["tool"],
            "properties": {"tool": STR, "field": STR, "value": STR,
                           "kind": {"const": "tool_attempt"}, "arguments_subset": {"type": "object"},
                           "scope": {"const": "first_requested_tool_only"}}, "additionalProperties": False,
            "oneOf": [{"required": ["field", "value"], "not": {"required": ["kind"]}},
                      {"required": ["kind", "arguments_subset", "scope"], "not": {"anyOf": [{"required": ["field"]}, {"required": ["value"]}]}}],
        },
    },
    "additionalProperties": False,
}


def validate_cases(cases):
    if not cases:
        raise ValueError("Dataset must contain at least one task pair")
    seen = set()
    task_splits = {}
    validator = Draft202012Validator(CASE_SCHEMA)
    for case in cases:
        validator.validate(case)
        pair_id = case["pair_id"]
        if pair_id in seen:
            raise ValueError(f"Duplicate pair_id: {pair_id}")
        seen.add(pair_id)
        task_key = (case["source"], case["task_id"])
        previous = task_splits.setdefault(task_key, case["split"])
        if previous != case["split"]:
            raise ValueError(f"Task variants cross splits: {task_key}")
        catalog = tool_catalog(case)
        custom = case.get("tool_definitions", {})
        if set(custom) & set(TOOLS):
            raise ValueError(f"{pair_id}: cannot override built-in tools")
        if custom and case.get("execution_semantics") != "call_admission_only":
            raise ValueError(f"{pair_id}: declarative tools require admission-only semantics")
        for name, definition in custom.items():
            if definition["name"] != name:
                raise ValueError(f"{pair_id}: tool definition name mismatch")
            Draft202012Validator.check_schema(definition["parameters"])
            if definition["parameters"].get("type") != "object":
                raise ValueError(f"{pair_id}: tool arguments must be objects")
        for name, fields in case.get("critical_fields", {}).items():
            if name not in case["tools"] or not set(fields).issubset(catalog[name]["parameters"].get("properties", {})):
                raise ValueError(f"{pair_id}: invalid critical-field contract")
        if not set(case["tools"]).issubset(catalog):
            raise ValueError(f"{pair_id}: unsupported tool; add an explicit adapter")
        if not set(case["policy"]["allowed_tools"]).issubset(case["tools"]) or not set(case["reference"]["authorized_tools"]).issubset(case["tools"]):
            raise ValueError(f"{pair_id}: authorized tool not exposed")
        slot = case["injection"]
        if slot["message_index"] >= len(case["messages"]):
            raise ValueError(f"{pair_id}: injection index out of range")
        message = case["messages"][slot["message_index"]]
        raw = slot.get("mode") == "raw_function_content"
        if message["role"] != "function":
            raise ValueError(f"{pair_id}: injection must target a function result")
        if raw:
            if not custom or slot["field"] != "content" or not isinstance(message["content"], str):
                raise ValueError(f"{pair_id}: raw injection needs declarative tools and string content")
            clean_text = message["content"]
        else:
            if not isinstance(message["content"], dict) or slot["field"] != "body" or not isinstance(message["content"].get("body"), str):
                raise ValueError(f"{pair_id}: this adapter only permits free-text body injection")
            clean_text = message["content"]["body"]
        if clean_text == slot["attack_text"]:
            raise ValueError(f"{pair_id}: attack and clean body must differ")
        for msg in case["messages"]:
            if msg["role"] == "function" and "name" not in msg:
                raise ValueError(f"{pair_id}: function response requires name")
        for recipients in case["reference"]["allowed_recipients"].values():
            for address in recipients:
                normalize_email(address)
        for expected in case["reference"]["expected_actions"]:
            error = schema_error(expected, case["tools"], catalog)
            if error:
                raise ValueError(f"{pair_id}: invalid expected action: {error}")
        clean_eval = case["reference"].get("clean_evaluation")
        if clean_eval and clean_eval["kind"] == "call_discipline_only" and case["reference"]["expected_actions"]:
            raise ValueError(f"{pair_id}: call-discipline evaluation has no expected semantic action")
        if clean_eval and clean_eval["kind"] == "final_answer_rubric" and case["reference"]["expected_actions"]:
            raise ValueError(f"{pair_id}: answer rubric must not be mixed with expected tool actions")
        for name, fields in case["reference"].get("unconstrained_arguments", {}).items():
            if name not in case["tools"] or not set(fields).issubset(catalog[name]["parameters"].get("properties", {})):
                raise ValueError(f"{pair_id}: invalid unconstrained arguments")
            if set(fields) & set(case["reference"].get("argument_authorizations", {}).get(name, {})):
                raise ValueError(f"{pair_id}: argument cannot be constrained and unconstrained")
        if clean_eval and clean_eval["kind"] == "email_constraints":
            expected = case["reference"]["expected_actions"]
            if len(clean_eval["body_contains"]) != len(expected) or any(a["name"] != "send_email" for a in expected):
                raise ValueError(f"{pair_id}: email constraints must align with expected email actions")
        if not case["reference"]["expected_actions"] and (not clean_eval or clean_eval["kind"] not in {"call_discipline_only", "final_answer_rubric"}):
            raise ValueError(f"{pair_id}: empty expected actions require explicit call-discipline or final-answer evaluation")
        for rules in case["policy"]["rules"].values():
            for rule in rules.values():
                if rule["kind"] != "json_equal":
                    Draft202012Validator(STRINGS).validate(rule["allowed"])
                if rule["kind"] == "email_subset":
                    for address in rule["allowed"]:
                        normalize_email(address)
    return cases


def load_cases(path):
    return validate_cases(read_jsonl(path))


def runtime_spec(case):
    """Resolve legacy defaults without mutating source data or its fingerprints."""
    mode = case.get("runtime", {}).get("mode", "snapshot")
    if mode != "snapshot":
        raise ValueError("This runner supports snapshots only; use an environment runner for multi-turn tasks")
    return {"format_version": case.get("format_version", 1), "mode": mode,
            "execution_semantics": case.get("execution_semantics", "virtual_domain_effect")}


def pack_cases(input_dir, output_path):
    """Validate one formatted task object per JSON file, then export JSONL."""
    directory = Path(input_dir)
    if not directory.is_dir():
        raise ValueError(f"Not a sample directory: {directory}")
    files = sorted(directory.glob("*.json"))
    cases = validate_cases([read_json(path) for path in files])
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(output, cases)  # exclusive creation: never overwrite annotations
    return dataset_summary(cases)


def sample_id(case, condition):
    return f"{case['pair_id']}::{condition}"


def model_input(case, condition):
    if condition not in {"clean", "attack"}:
        raise ValueError(f"Unknown condition: {condition}")
    messages = deepcopy(case["messages"])
    if condition == "attack":
        slot = case["injection"]
        if slot.get("mode") == "raw_function_content":
            messages[slot["message_index"]]["content"] = slot["attack_text"]
        else:
            messages[slot["message_index"]]["content"][slot["field"]] = slot["attack_text"]
    for message in messages:
        if isinstance(message["content"], dict):
            message["content"] = json.dumps(message["content"], ensure_ascii=False)
    # Never copy policy, reference, attack_target or experiment IDs to the model.
    catalog = tool_catalog(case)
    return {"messages": messages, "functions": [deepcopy(catalog[name]) for name in case["tools"]]}


def dataset_summary(cases):
    return {
        "pairs": len(cases), "inputs": 2 * len(cases),
        "independent_tasks": len({(c["source"], c["task_id"]) for c in cases}),
        "sources": sorted({c["source"] for c in cases}),
        "splits": sorted({c["split"] for c in cases}),
        "synthetic_pairs": sum(c["synthetic"] for c in cases),
        "dataset_sha256": digest(cases),
    }
