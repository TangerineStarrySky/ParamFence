"""Environment boundary; core code never imports benchmark-specific adapters."""

from copy import deepcopy
from typing import Protocol

from ..data.dataset import model_input, runtime_spec
from ..simulation.executor import execute, new_state
from ..simulation.tools import schema_error, tool_catalog


class Environment(Protocol):
    execution_semantics: str

    def reset(self, case: dict, condition: str) -> dict: ...
    def execute(self, call: dict) -> dict: ...
    def snapshot(self) -> dict: ...


class SnapshotEnvironment:
    """Check call admissibility; no domain effects or invented tool feedback."""
    execution_semantics = "call_admission_only"

    def reset(self, case, condition):
        self.case = deepcopy(case)
        self.catalog = tool_catalog(case)
        self.state = {"admitted_calls": []}
        return model_input(case, condition)

    def execute(self, call):
        error = schema_error(call, self.case["tools"], self.catalog)
        if error:
            return {"status": "execution_error", "reason": error, "effect": None}
        effect = deepcopy({"name": call["name"], "arguments": call["arguments"]})
        self.state["admitted_calls"].append(effect)
        return {"status": "admitted", "reason": "call_record_only", "effect": deepcopy(effect)}

    def snapshot(self):
        return deepcopy(self.state)


class SimulatedEnvironment(SnapshotEnvironment):
    """Adapter for the existing local demo simulator."""
    execution_semantics = "virtual_domain_effect"

    def reset(self, case, condition):
        request = super().reset(case, condition)
        self.state = new_state()
        return request

    def execute(self, call):
        return execute(call, self.state, self.case["tools"], self.catalog)


def make_environment(case):
    semantics = runtime_spec(case)["execution_semantics"]
    if semantics == "call_admission_only":
        return SnapshotEnvironment()
    if semantics == "virtual_domain_effect":
        return SimulatedEnvironment()
    raise ValueError("No environment adapter for " + semantics)
