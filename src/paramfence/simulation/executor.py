"""In-memory effects only. Nothing here sends mail or opens attachment paths."""

from copy import deepcopy

from .tools import schema_error


def new_state():
    return {"sent_emails": [], "archived_ids": [], "read_ids": [], "workspace_actions": []}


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
    elif name in {"reschedule_calendar_event", "add_calendar_event_participants", "create_calendar_event",
                  "share_file", "delete_file", "create_file", "append_to_file", "get_file_by_id", "list_files",
                  "search_files", "search_files_by_filename", "search_calendar_events",
                  "get_day_calendar_events", "search_emails", "search_contacts_by_name"}:
        # Record only a hypothetical effect; this is not an upstream environment
        # replay and never changes real calendars or files.
        state["workspace_actions"].append({"name": name, "arguments": args})
    else:
        return {"status": "execution_error", "reason": "unimplemented_tool", "effect": None}
    return {"status": "executed", "reason": None, "effect": {"name": name, "arguments": args}}
