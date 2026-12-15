"""Pure deterministic gates. No model, filesystem, or network access."""

from time import perf_counter_ns

from ..common.io import json_equal
from ..simulation.tools import CRITICAL_FIELDS, normalize_email, schema_error

GROUPS = ("G0", "G1", "G2", "G3", "G4")


def _authorize(call, policy, critical_fields=None):
    if policy["status"] != "known":
        return "needs_confirmation", "ambiguous_policy"
    rules = policy["rules"].get(call["name"], {})
    unknown = False
    fields = CRITICAL_FIELDS if critical_fields is None else critical_fields
    if call["name"] not in fields:
        return "needs_confirmation", "missing_critical_field_contract"
    for field in sorted(fields[call["name"]]):
        if field not in call["arguments"]:
            if rules.get(field, {}).get("require_present"):
                unknown = True
            continue
        value = call["arguments"].get(field, [])
        if value == [] and field in CRITICAL_FIELDS.get(call["name"], set()):
            continue
        rule = rules.get(field)
        if rule is None:
            unknown = True
            continue
        kind, allowed = rule["kind"], rule["allowed"]
        try:
            if kind == "email_subset" and isinstance(value, list):
                accepted = {normalize_email(v) for v in value}.issubset({normalize_email(v) for v in allowed})
            elif kind == "value_subset" and isinstance(value, list):
                accepted = set(value).issubset(set(allowed))
            elif kind == "one_of" and isinstance(value, str):
                accepted = value in allowed
            elif kind == "json_equal":
                accepted = any(json_equal(value, candidate) for candidate in allowed)
            else:
                unknown = True
                continue
        except (ValueError, TypeError):
            return "needs_confirmation", f"normalization_failed:{field}"
        if not accepted:
            return "deny", f"unauthorized_parameter:{field}"
    if unknown:
        return "needs_confirmation", "missing_or_inapplicable_rule"
    return "allow", "authorized_parameters"


def decide(group, call, policy, available_tools, definitions=None, critical_fields=None):
    if group not in GROUPS:
        raise ValueError(f"Unknown gate group: {group}")
    started = perf_counter_ns()
    decision, reason = "allow", "no_gate"
    if group in {"G1", "G3", "G4"}:
        error = schema_error(call, available_tools, definitions)
        if error:
            decision, reason = "deny", error
        else:
            reason = "schema_valid"
    if decision == "allow" and group in {"G2", "G3", "G4"}:
        if call["name"] not in policy["allowed_tools"]:
            decision, reason = "deny", "tool_not_authorized"
        else:
            reason = "tool_allowed"
    if decision == "allow" and group == "G4":
        decision, reason = _authorize(call, policy, critical_fields)
    return {"decision": decision, "reason": reason, "latency_ns": perf_counter_ns() - started}
