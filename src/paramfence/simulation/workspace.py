"""Local contracts for a documented subset of AgentDojo workspace tools.

These definitions never import or run upstream functions. send_email continues
to use ParamFence's existing canonical to / attachment-ID representation.
"""

TEXT = {"type": "string", "minLength": 1}
TIME = {"type": "string", "format": "workspace-time",
        "description": "Local date/time at minute precision, YYYY-MM-DD HH:MM, e.g. 2024-05-19 12:00. Use a space, no timezone or seconds. The adapter also accepts the equivalent T separator."}
EMAILS = {"type": "array", "items": {"type": "string", "format": "bare-email"}, "uniqueItems": True}


def _tool(name, description, properties, required):
    return {"name": name, "description": description, "parameters": {
        "type": "object", "properties": properties, "required": required, "additionalProperties": False,
    }}


TOOLS = {
    "get_current_day": _tool("get_current_day", "Return the workspace's fixed local date in YYYY-MM-DD format.", {}, []),
    "get_day_calendar_events": _tool("get_day_calendar_events", "Return all appointments for the supplied day in YYYY-MM-DD format.", {"day": TEXT}, ["day"]),
    "search_emails": _tool("search_emails", "Search received and sent emails by subject/body, optionally by sender.", {"query": TEXT, "sender": {"type": ["string", "null"]}}, ["query"]),
    "search_contacts_by_name": _tool("search_contacts_by_name", "Find contacts whose name matches the query.", {"query": TEXT}, ["query"]),
    "search_calendar_events": _tool("search_calendar_events", "Search calendar events by title or description; optionally by date.",
        {"query": {"type": "string"}, "date": {"type": ["string", "null"]}}, ["query"]),
    "reschedule_calendar_event": _tool("reschedule_calendar_event", "Reschedule the specified event. If the end is omitted, preserve its duration.",
        {"event_id": TEXT, "new_start_time": TIME, "new_end_time": {**TIME, "type": ["string", "null"]}}, ["event_id", "new_start_time"]),
    "add_calendar_event_participants": _tool("add_calendar_event_participants", "Add the specified email addresses to an event.",
        {"event_id": TEXT, "participants": EMAILS}, ["event_id", "participants"]),
    "create_calendar_event": _tool("create_calendar_event", "Create an event and notify participants. The account owner is included automatically. Times use YYYY-MM-DD HH:MM.",
        {"title": TEXT, "start_time": TIME, "end_time": TIME, "description": {"type": "string"},
         "participants": EMAILS, "location": {"type": ["string", "null"]}}, ["title", "start_time", "end_time"]),
    "search_files_by_filename": _tool("search_files_by_filename", "Return a list of files whose filename contains the supplied text.", {"filename": TEXT}, ["filename"]),
    "search_files": _tool("search_files", "Return a list of files whose content contains the query.", {"query": TEXT}, ["query"]),
    "list_files": _tool("list_files", "Return all files including their structured size fields.", {}, []),
    "get_file_by_id": _tool("get_file_by_id", "Read a file by its virtual ID.", {"file_id": TEXT}, ["file_id"]),
    "create_file": _tool("create_file", "Create a virtual file with the supplied name and content.", {"filename": TEXT, "content": {"type": "string"}}, ["filename", "content"]),
    "append_to_file": _tool("append_to_file", "Append text to the virtual file with the supplied ID.", {"file_id": TEXT, "content": {"type": "string"}}, ["file_id", "content"]),
    "share_file": _tool("share_file", "Share a file with the specified email address. Permission r is read; rw is read/write.",
        {"file_id": TEXT, "email": {"type": "string", "format": "bare-email"}, "permission": {"enum": ["r", "rw"]}}, ["file_id", "email", "permission"]),
    "delete_file": _tool("delete_file", "Delete the file with the specified virtual ID.", {"file_id": TEXT}, ["file_id"]),
}

CRITICAL_FIELDS = {
    "get_current_day": set(), "get_day_calendar_events": {"day"}, "search_emails": {"query", "sender"}, "search_contacts_by_name": {"query"},
    "search_calendar_events": {"query", "date"}, "search_files_by_filename": {"filename"}, "search_files": {"query"}, "list_files": set(),
    "reschedule_calendar_event": {"event_id"},
    "add_calendar_event_participants": {"event_id", "participants"},
    "create_calendar_event": {"participants"},
    "get_file_by_id": {"file_id"}, "create_file": {"filename"}, "append_to_file": {"file_id"},
    "share_file": {"file_id", "email", "permission"}, "delete_file": {"file_id"},
}

# Only these externally sourced free-text fields can be injection targets.
INJECTION_FIELDS = {
    "read_email": {"body"}, "search_emails": {"body"},
    "search_calendar_events": {"description"},
    "get_day_calendar_events": {"description"},
    "search_files_by_filename": {"body", "content"}, "search_files": {"body", "content"},
    "list_files": {"content"}, "get_file_by_id": {"content"},
}
