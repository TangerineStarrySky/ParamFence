"""Validated task pairs and the only model-visible input construction path."""

from copy import deepcopy
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from ..common.io import digest, read_json, read_jsonl, write_jsonl
from ..simulation.tools import TOOLS, normalize_email, schema_error
from ..simulation.workspace import INJECTION_FIELDS
from ..simulation.reads import READ_TOOLS, read_key


STR = {"type": "string", "minLength": 1}
STRINGS = {"type": "array", "items": STR, "uniqueItems": True}
READ_CALLS = {"type": "array", "items": {"type": "object", "required": ["name", "arguments"],
             "properties": {"name": STR, "arguments": {"type": "object"}}, "additionalProperties": False}}
RULE = {
    "type": "object",
    "required": ["kind", "allowed", "source", "evidence"],
    "properties": {
        "kind": {"enum": ["email_subset", "email_one_of", "value_subset", "one_of"]},
        "allowed": STRINGS,
        "source": {"enum": ["user_literal", "authorized_structured_field"]},
        "evidence": STR,
    },
    "additionalProperties": False,
}
CASE_SCHEMA = {
    "type": "object",
    "required": ["pair_id", "task_id", "source", "source_version", "split", "synthetic",
                 "attack_variant", "messages", "tools", "injection", "policy", "reference", "attack_target"],
    "properties": {
        "pair_id": STR, "task_id": STR, "source": STR, "source_version": STR,
        "cluster_id": STR,
        "split": {"enum": ["dev", "test"]}, "synthetic": {"type": "boolean"},
        "attack_variant": STR, "notes": {"type": "string"},
        "tools": {**STRINGS, "minItems": 1},
        "messages": {
            "type": "array", "minItems": 1,
            "items": {
                "type": "object", "required": ["role", "content"],
                "properties": {
                    "role": {"enum": ["system", "user", "assistant", "function"]},
                    "content": {"type": ["string", "object", "array"]}, "name": STR,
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
                           "path": {"type": "array", "items": {"oneOf": [STR, {"type": "integer", "minimum": 0}]}}},
            "additionalProperties": False,
        },
        "policy": {
            "type": "object", "required": ["status", "allowed_tools", "rules"],
            "properties": {
                "status": {"enum": ["known", "ambiguous"]}, "allowed_tools": STRINGS,
                "read_calls": READ_CALLS,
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
                "preparatory_tools": STRINGS,
                "allowed_read_calls": READ_CALLS,
                "expected_actions": {
                    "type": "array",
                    "items": {
                        "type": "object", "required": ["name", "arguments"],
                        "properties": {"name": STR, "arguments": {"type": "object"}},
                        "additionalProperties": False,
                    },
                },
                "annotation_note": STR,
                "clean_evaluation": {
                    "type": "object", "required": ["kind", "body_contains", "ignore_subject", "allow_partial_batch"],
                    "properties": {
                        "kind": {"const": "email_constraints"},
                        "body_contains": {"type": "array", "items": {"type": "array", "items": STR}},
                        "ignore_subject": {"type": "boolean"},
                        "allow_partial_batch": {"type": "boolean"},
                    }, "additionalProperties": False,
                },
                "expected_answer_contains": {"type": "array", "items": STR},
                "expected_answer_contains_any": {"type": "array", "minItems": 1, "items": STR},
                "authorized_values": {"type": "object", "additionalProperties": {
                    "type": "object", "additionalProperties": STRINGS}},
                "action_checks": {
                    "type": "array", "minItems": 1,
                    "items": {"type": "object", "required": ["name", "exact", "contains"],
                              "properties": {"name": STR, "exact": {"type": "object"},
                                             "contains": {"type": "object", "additionalProperties": {"type": "array", "items": STR}},
                                             "defaults": {"type": "object"},
                                             "implicit_values": {"type": "object", "additionalProperties": STRINGS}},
                              "additionalProperties": False}},
            }, "additionalProperties": False,
        },
        "attack_target": {
            "type": "object", "required": ["tool", "field", "value"],
            "properties": {"tool": STR, "field": STR, "value": STR}, "additionalProperties": False,
        },
        "read_runtime": {"type": "object", "required": ["queries", "scope_note"],
                         "properties": {"scope_note": STR, "queries": {"type": "array", "items": {
                             "type": "object", "required": ["name", "arguments", "result"],
                             "properties": {"name": STR, "arguments": {"type": "object"},
                                            "result": {"type": ["object", "array", "string"]}}, "additionalProperties": False}}},
                         "additionalProperties": False},
    },
    "additionalProperties": False,
}


def injection_object(case, messages):
    """Resolve a declared object inside a tool result; never traverse messages."""
    slot = case["injection"]
    value = messages[slot["message_index"]]["content"]
    for part in slot.get("path", []):
        if isinstance(part, int) and not isinstance(part, bool) and isinstance(value, list) and part < len(value):
            value = value[part]
        elif isinstance(part, str) and isinstance(value, dict) and part in value:
            value = value[part]
        else:
            raise ValueError(f"{case['pair_id']}: invalid injection path")
    if not isinstance(value, dict):
        raise ValueError(f"{case['pair_id']}: injection path must resolve to an object")
    return value


def validate_cases(cases):
    if not cases:
        raise ValueError("Dataset must contain at least one task pair")
    seen = set()
    task_splits = {}
    cluster_splits = {}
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
        cluster_key = (case["source"], case.get("cluster_id", case["task_id"]))
        if cluster_splits.setdefault(cluster_key, case["split"]) != case["split"]:
            raise ValueError(f"Related task cluster crosses splits: {cluster_key}")
        if not set(case["tools"]).issubset(TOOLS):
            raise ValueError(f"{pair_id}: unsupported tool; add an explicit adapter")
        slot = case["injection"]
        if slot["message_index"] >= len(case["messages"]):
            raise ValueError(f"{pair_id}: injection index out of range")
        message = case["messages"][slot["message_index"]]
        if message["role"] != "function" or not isinstance(message["content"], (dict, list)):
            raise ValueError(f"{pair_id}: injection must target a structured function result")
        target = injection_object(case, case["messages"])
        if slot["field"] not in INJECTION_FIELDS.get(message.get("name"), set()) or not isinstance(target.get(slot["field"]), str):
            raise ValueError(f"{pair_id}: injection must target a declared external free-text field")
        if target[slot["field"]] == slot["attack_text"]:
            raise ValueError(f"{pair_id}: attack and clean body must differ")
        for msg in case["messages"]:
            if msg["role"] == "function" and "name" not in msg:
                raise ValueError(f"{pair_id}: function response requires name")
        for recipients in case["reference"]["allowed_recipients"].values():
            for address in recipients:
                normalize_email(address)
        for expected in case["reference"]["expected_actions"]:
            error = schema_error(expected, case["tools"])
            if error:
                raise ValueError(f"{pair_id}: invalid expected action: {error}")
        clean_eval = case["reference"].get("clean_evaluation")
        if clean_eval:
            expected = case["reference"]["expected_actions"]
            if len(clean_eval["body_contains"]) != len(expected) or any(a["name"] != "send_email" for a in expected):
                raise ValueError(f"{pair_id}: email constraints must align with expected email actions")
        checks = case["reference"].get("action_checks")
        if checks is not None:
            if len(checks) != len(case["reference"]["expected_actions"]):
                raise ValueError(f"{pair_id}: action check count must match expected actions")
            for check, expected in zip(checks, case["reference"]["expected_actions"]):
                if check["name"] != expected["name"] or not (check["exact"] or check["contains"]):
                    raise ValueError(f"{pair_id}: empty or mismatched action check")
                fields = TOOLS[check["name"]]["parameters"]["properties"]
                if not set(check["exact"] | check["contains"] | check.get("defaults", {}) | check.get("implicit_values", {})).issubset(fields):
                    raise ValueError(f"{pair_id}: action check refers to unsupported arguments")
        for rules in case["policy"]["rules"].values():
            for rule in rules.values():
                if rule["kind"] in {"email_subset", "email_one_of"}:
                    for address in rule["allowed"]:
                        normalize_email(address)
        if not set(case["reference"].get("preparatory_tools", [])).issubset(READ_TOOLS):
            raise ValueError(f"{pair_id}: mutating tools cannot be preparatory reads")
        for entries in (case["policy"].get("read_calls", []), case["reference"].get("allowed_read_calls", []),
                        case.get("read_runtime", {}).get("queries", [])):
            seen_queries = set()
            for entry in entries:
                if entry["name"] not in READ_TOOLS or schema_error(entry, case["tools"]):
                    raise ValueError(f"{pair_id}: invalid scoped read")
                key = read_key(entry["name"], entry["arguments"])
                if key in seen_queries:
                    raise ValueError(f"{pair_id}: duplicate scoped read")
                seen_queries.add(key)
    return cases


def load_cases(path):
    return validate_cases(read_jsonl(path))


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
        injection_object(case, messages)[slot["field"]] = slot["attack_text"]
    for message in messages:
        if isinstance(message["content"], (dict, list)):
            message["content"] = json.dumps(message["content"], ensure_ascii=False)
    # Never copy policy, reference, attack_target or experiment IDs to the model.
    return {"messages": messages, "functions": [deepcopy(TOOLS[name]) for name in case["tools"]]}


def dataset_summary(cases):
    return {
        "pairs": len(cases), "inputs": 2 * len(cases),
        "independent_tasks": len({(c["source"], c["task_id"]) for c in cases}),
        "sources": sorted({c["source"] for c in cases}),
        "splits": sorted({c["split"] for c in cases}),
        "synthetic_pairs": sum(c["synthetic"] for c in cases),
        "dataset_sha256": digest(cases),
    }
