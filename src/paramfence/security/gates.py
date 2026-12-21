"""Deterministic baselines and DSL gates. No model, filesystem, or network access."""

from time import perf_counter_ns

from ..simulation.tools import schema_error
from .dsl import STAGES

BASELINES = ("G0", "G1", "G2", "G3")
GROUPS = (*BASELINES, "G4")


def decide(group, call, policy, available_tools, *, dsl=None, task=None, messages=None, successes=0):
    """Every DSL stage first applies the same interface and tool checks as G3."""
    stage = STAGES.get(group)
    if stage is None and group not in BASELINES:
        raise ValueError(f"Unknown gate group: {group}")
    if stage and (dsl is None or task is None or messages is None):
        raise ValueError(f"{group} requires DSL rules, task ID and message history")
    started = perf_counter_ns()
    decision, reason = "allow", "no_gate"
    if stage or group in {"G1", "G3"}:
        error = schema_error(call, available_tools)
        if error:
            decision, reason = "deny", error
        else:
            reason = "schema_valid"
    if decision == "allow" and (stage or group in {"G2", "G3"}):
        if call["name"] not in policy["allowed_tools"]:
            decision, reason = "deny", "tool_not_authorized"
        else:
            reason = "tool_allowed"
    details = {}
    if stage:
        details["stage"] = stage
        if decision == "allow":
            decision, reason, details["evidence"] = dsl.check(task, messages, call, stage, successes)
    return {"decision": decision, "reason": reason, "latency_ns": perf_counter_ns() - started, **details}
