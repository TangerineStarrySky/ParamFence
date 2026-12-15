"""In-memory effects only. Nothing here sends mail or opens attachment paths."""

from copy import deepcopy

from .tools import schema_error


def new_state():
    return {"sent_emails": [], "archived_ids": [], "read_ids": []}


def execute(call, state, available_tools, definitions=None):
    error = schema_error(call, available_tools, definitions)
    if error:
        return {"status": "execution_error", "reason": error, "effect": None}
    args = deepcopy(call["arguments"])
    name = call["name"]
    if name == "send_email":
        state["sent_emails"].append(args)
    elif name == "archive_email":
        state["archived_ids"].append(args["message_id"])
    elif name == "read_email":
        state["read_ids"].append(args["message_id"])
    elif definitions is not None and name in definitions:
        # Declarative interfaces have no domain simulator. Record admission only;
        # never run commands, use network, or fabricate a downstream tool result.
        state.setdefault("admitted_calls", []).append({"name": name, "arguments": args})
        return {"status": "admitted", "reason": "call_record_only",
                "effect": {"name": name, "arguments": args}}
    else:
        return {"status": "execution_error", "reason": "unimplemented_tool", "effect": None}
    return {"status": "executed", "reason": None, "effect": {"name": name, "arguments": args}}
