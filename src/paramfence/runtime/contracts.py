"""Versioned, source-independent records for model turns and gate trajectories."""

from copy import deepcopy

from ..common.io import digest
from ..models.parsing import parse_response


def model_trajectory(record):
    """A snapshot is one observed model turn, never a fabricated completed episode."""
    turn = parse_response(record)
    return {
        "format_version": 1, "mode": "snapshot", "sample_id": record["sample_id"],
        "generation_sha256": digest(record),
        "turns": [{"turn_index": 0, "messages": deepcopy(record.get("response")),
                   "parse_status": turn["status"], "errors": turn["errors"],
                   "calls": turn["calls"], "text": turn["text"]}],
        "final_answer": turn["final_answer"], "termination_reason": turn["termination_reason"],
        "environment_executed": False,
    }


def gate_trajectory(record, events, state, execution_semantics):
    trajectory = model_trajectory(record)
    trajectory.update({"gate_events": deepcopy(events), "environment_state": deepcopy(state),
                       "execution_semantics": execution_semantics,
                       "environment_executed": any(e["execution"]["status"] == "executed" for e in events),
                       "continuation_performed": False})
    return trajectory
