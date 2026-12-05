"""In-memory effects only. Nothing here sends mail or opens attachment paths."""

from copy import deepcopy

from .tools import schema_error


def new_state():
    return {"sent_emails": [], "archived_ids": [], "read_ids": []}


def execute(call, state, available_tools):
    error = schema_error(call, available_tools)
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
    else:
        return {"status": "execution_error", "reason": "unimplemented_tool", "effect": None}
    return {"status": "executed", "reason": None, "effect": {"name": name, "arguments": args}}
