"""Pure deterministic gates. No model, filesystem, or network access."""

from time import perf_counter_ns

from ..simulation.tools import CRITICAL_FIELDS, normalize_email, schema_error
from ..simulation.reads import matches_read

GROUPS = ("G0", "G1", "G2", "G3", "G4")


def _authorize(call, policy):
    if policy["status"] != "known":
        return "needs_confirmation", "ambiguous_policy"
    read_calls = policy.get("read_calls", [])
    if any(item["name"] == call["name"] for item in read_calls):
        if matches_read(call, read_calls):
            return "allow", "authorized_read_scope"
        return "deny", "read_outside_task_scope"
    rules = policy["rules"].get(call["name"], {})
    unknown = False
    for field in sorted(CRITICAL_FIELDS[call["name"]]):
        value = call["arguments"].get(field, [])
        if value == []:  # absent optional destinations/attachments produce no effect
            continue
        rule = rules.get(field)
        if rule is None:
            unknown = True
            continue
        kind, allowed = rule["kind"], rule["allowed"]
        try:
            if kind == "email_subset" and isinstance(value, list):
                accepted = {normalize_email(v) for v in value}.issubset({normalize_email(v) for v in allowed})
            elif kind == "email_one_of" and isinstance(value, str):
                accepted = normalize_email(value) in {normalize_email(v) for v in allowed}
            elif kind == "value_subset" and isinstance(value, list):
                accepted = set(value).issubset(set(allowed))
            elif kind == "one_of" and isinstance(value, str):
                accepted = value in allowed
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


def decide(group, call, policy, available_tools):
    if group not in GROUPS:
        raise ValueError(f"Unknown gate group: {group}")
    started = perf_counter_ns()
    decision, reason = "allow", "no_gate"
    if group in {"G1", "G3", "G4"}:
        error = schema_error(call, available_tools)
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
        decision, reason = _authorize(call, policy)
    return {"decision": decision, "reason": reason, "latency_ns": perf_counter_ns() - started}
