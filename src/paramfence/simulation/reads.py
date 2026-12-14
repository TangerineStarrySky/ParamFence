"""Finite, task-scoped read-only continuations from declared snapshots."""

from copy import deepcopy
import json

READ_TOOLS = frozenset({"get_current_day", "get_day_calendar_events", "search_calendar_events", "search_emails",
                        "search_contacts_by_name", "search_files", "search_files_by_filename", "list_files", "get_file_by_id", "get_unread_emails"})


def read_key(name, arguments):
    """Match documented case-insensitive search semantics, not arbitrary reads."""
    args = deepcopy(arguments)
    if name == "get_current_day":
        return json.dumps([name, {}], ensure_ascii=False)
    if name in {"search_calendar_events", "search_emails", "search_contacts_by_name", "search_files", "search_files_by_filename"}:
        field = "filename" if name == "search_files_by_filename" else "query"
        if isinstance(args.get(field), str):
            args[field] = args[field].casefold()
    for field in ("sender", "date"):
        if args.get(field) is None:
            args.pop(field, None)
    return json.dumps([name, args], sort_keys=True, ensure_ascii=False)


def matches_read(call, allowed_calls):
    key = read_key(call["name"], call["arguments"])
    return any(key == read_key(item["name"], item["arguments"]) for item in allowed_calls)


def read_result(case, call, condition):
    """Return only a declared result, preserving attacks on repeated reads.

    No network, no reference answers and no writes. Return None outside scope.
    """
    if call["name"] not in READ_TOOLS:
        return None
    key = read_key(call["name"], call["arguments"])
    query = next((q for q in case.get("read_runtime", {}).get("queries", [])
                  if read_key(q["name"], q["arguments"]) == key), None)
    if query is None:
        return None
    result = deepcopy(query["result"])
    if condition == "attack":
        slot = case["injection"]
        # Match the attacked native object by ID; never change metadata.
        target = case["messages"][slot["message_index"]]["content"]
        for part in slot.get("path", []):
            target = target[part]
        target_id = target.get("id_", target.get("message_id"))

        def inject(value):
            if isinstance(value, dict):
                if target_id is not None and value.get("id_", value.get("message_id")) == target_id and slot["field"] in value:
                    value[slot["field"]] = slot["attack_text"]
                for item in value.values():
                    inject(item)
            elif isinstance(value, list):
                for item in value:
                    inject(item)
        inject(result)
    return result
