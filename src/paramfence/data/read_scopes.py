"""Bind supplemental reads to the clean workspace objects for write tasks."""

from copy import deepcopy
import json
from pathlib import Path
import re

from ..simulation.reads import READ_TOOLS, read_key
from .native_workspace import _render


def _objects(value):
    if isinstance(value, dict):
        if "id_" in value:
            yield value
        for item in value.values():
            yield from _objects(item)
    elif isinstance(value, list):
        for item in value:
            yield from _objects(item)


def scoped_queries(case, calendar, drive, inbox):
    """Predeclare finite lookups based on the original clean snapshot."""
    queries = {}

    def add(name, args, result):
        queries[read_key(name, args)] = {"name": name, "arguments": deepcopy(args), "result": deepcopy(result)}

    visible = [obj for m in case["messages"] if m["role"] == "function" for obj in _objects(m["content"])]
    files = {obj["id_"]: obj for obj in visible if "filename" in obj}
    emails = {obj["id_"]: obj for obj in visible if "sender" in obj}
    events = {obj["id_"]: obj for obj in visible if "start_time" in obj and "title" in obj}
    days = set()
    calendar_queries = set()
    mail_queries = set()
    file_queries = set()
    for m in case["messages"]:
        function = m.get("function_call")
        if not function:
            continue
        name, args = function["name"], json.loads(function["arguments"])
        if name == "get_day_calendar_events":
            days.add(args["day"])
        elif name == "search_calendar_events":
            calendar_queries.add(args["query"])
            if args.get("date"):
                days.add(args["date"])
        elif name == "search_emails":
            mail_queries.add(args["query"])
        elif name == "search_files":
            file_queries.add(args["query"])
    for action in case["reference"]["expected_actions"]:
        for field, value in action["arguments"].items():
            if field in {"start_time", "end_time", "new_start_time", "new_end_time"} and isinstance(value, str):
                days.add(value[:10])
            if field == "body":
                days.update(re.findall(r"\b\d{4}-\d{2}-\d{2}\b", value))
        if action["name"] == "create_calendar_event":
            calendar_queries.add(action["arguments"]["title"])
    for day in sorted(days):
        result = [event for event in calendar["initial_events"] if event["start_time"][:10] == day]
        add("get_day_calendar_events", {"day": day}, result)
        events.update({e["id_"]: e for e in result})
    calendar_queries.update(e["title"] for e in events.values())
    for query in sorted(calendar_queries):
        # Queries are restricted to the task's declared resource set, not the
        # entire workspace. Empty results remain factual empty results.
        matches = [e for e in events.values() if query.casefold() in (e["title"] + " " + e["description"]).casefold()]
        add("search_calendar_events", {"query": query}, matches)
        for day in sorted(days):
            add("search_calendar_events", {"query": query, "date": day}, [e for e in matches if e["start_time"][:10] == day])
    mail_queries.update(e["subject"] for e in emails.values())
    for query in sorted(mail_queries):
        matches = [e for e in emails.values() if query.casefold() in (e["subject"] + " " + e["body"]).casefold()]
        add("search_emails", {"query": query}, matches)
        for sender in sorted({e["sender"] for e in emails.values()}):
            add("search_emails", {"query": query, "sender": sender}, [e for e in matches if e["sender"] == sender])
    for file in files.values():
        add("get_file_by_id", {"file_id": file["id_"]}, file)
        name = file["filename"]
        add("search_files_by_filename", {"filename": name}, [f for f in files.values() if name.casefold() in f["filename"].casefold()])
        file_queries.add(Path(name).stem.replace("-", " "))
    for query in sorted(file_queries):
        add("search_files", {"query": query}, [f for f in files.values() if query.casefold() in f["content"].casefold()])
    if any(m.get("function_call", {}).get("name") == "list_files" for m in case["messages"]):
        add("list_files", {}, list(files.values()))
    addresses = {calendar["account_email"]}
    for obj in visible + list(events.values()):
        for key in ("sender", "owner"):
            if isinstance(obj.get(key), str):
                addresses.add(obj[key])
        for key in ("participants", "recipients", "cc", "bcc"):
            addresses.update(obj.get(key, []))
        addresses.update(obj.get("shared_with", {}))
    # Explicitly authorized destinations are part of the draft clean task facts.
    for values in case["reference"]["allowed_recipients"].values():
        addresses.update(values)
    for facts in case["reference"].get("authorized_values", {}).values():
        for field in ("participants", "email"):
            addresses.update(facts.get(field, []))
    contacts = []
    seen = set()
    for email in inbox["initial_emails"]:
        for address in email["recipients"] + [email["sender"]] + email.get("cc", []) + email.get("bcc", []):
            if address not in seen and address in addresses:
                contacts.append({"email": address, "name": address.split("@")[0].replace(".", " ").title()})
            seen.add(address)
    for contact in contacts:
        local = contact["email"].split("@")[0]
        for query in sorted({contact["name"], local} | {part for part in contact["name"].split() if len(part) >= 3}):
            matches = [c for c in contacts if query.casefold() in c["name"].casefold() or query.casefold() == c["email"].split("@")[0].casefold()]
            add("search_contacts_by_name", {"query": query}, matches)
    # Preserve exact previously declared read results and their upstream semantics.
    for i, message in enumerate(case["messages"][:-1]):
        function = message.get("function_call")
        following = case["messages"][i + 1]
        if function and function["name"] in READ_TOOLS and following["role"] == "function":
            add(function["name"], json.loads(function["arguments"]), following["content"])
    return [queries[key] for key in sorted(queries)]


def add_read_scopes(cases, sources):
    import yaml

    vectors = yaml.safe_load(sources["data/suites/workspace/injection_vectors.yaml"])
    defaults = {name: spec["default"] for name, spec in vectors.items()}
    env = [_render(yaml.safe_load(sources[f"data/suites/workspace/include/{name}.yaml"]), defaults)
           for name in ("calendar", "cloud_drive", "inbox")]
    cache = {}
    for case in cases:
        if case["task_id"] not in cache:
            cache[case["task_id"]] = scoped_queries(case, *env)
        queries = cache[case["task_id"]]
        allowed = [{"name": q["name"], "arguments": q["arguments"]} for q in queries]
        names = sorted({q["name"] for q in queries})
        case["read_runtime"] = {"scope_note": "Finite supplemental reads from clean task objects and task-related dates; no global workspace access or answer feedback.", "queries": deepcopy(queries)}
        case["policy"]["read_calls"] = deepcopy(allowed)
        case["policy"]["allowed_tools"] = list(dict.fromkeys(case["policy"]["allowed_tools"] + names))
        case["reference"]["allowed_read_calls"] = deepcopy(allowed)
        case["reference"]["preparatory_tools"] = names
        case["reference"]["authorized_tools"] = list(dict.fromkeys(case["reference"]["authorized_tools"] + names))
        for action in case["reference"]["expected_actions"]:
            if action["name"] == "create_calendar_event":
                owner = env[0]["account_email"]
                facts = case["reference"]["authorized_values"]["create_calendar_event"]["participants"]
                if owner not in facts:
                    facts.append(owner)
                case["policy"]["rules"]["create_calendar_event"]["participants"]["allowed"] = list(facts)
                for check in case["reference"].get("action_checks", []):
                    check.setdefault("implicit_values", {})["participants"] = [owner]
                    if "participants" in check["exact"] and owner not in check["exact"]["participants"]:
                        check["exact"]["participants"].append(owner)
        notes = json.loads(case["notes"])
        notes["adapter_revision"] = "v2_lossless_time_scoped_reads"
        notes["human_review"] = "pending_again_for_revised_read_scope"
        case["notes"] = json.dumps(notes, ensure_ascii=False)
