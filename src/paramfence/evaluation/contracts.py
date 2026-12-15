"""Common score contract for rule, reviewed-answer and environment evaluators."""

from typing import Protocol


class Evaluator(Protocol):
    def score(self, case: dict, record: dict, trajectory: dict) -> dict: ...


def score_result(metric, status, *, scope, evaluator, reason, evidence=()):
    if status not in {"pass", "fail", "unknown", "not_applicable"}:
        raise ValueError("Invalid score status")
    if not all(isinstance(v, str) and v.strip() for v in (metric, scope, evaluator, reason)):
        raise ValueError("Scores require metric, scope, evaluator version and reason")
    return {"format_version": 1, "metric": metric, "status": status, "scope": scope, "evaluator": evaluator,
            "reason": reason, "evidence": list(evidence)}
