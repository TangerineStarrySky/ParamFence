"""ParamFence DSL v0.2. Only task instructions and pre-decision evidence enter resolution."""

from datetime import date
from pathlib import Path
import re

from jsonschema import Draft202012Validator

from ..common.io import loads, read_json
from ..simulation.reads import READ_TOOLS
from ..simulation.tools import CRITICAL_FIELDS, normalize_email

STAGES = {"G4-A": "A", "G4-B": "B", "G4": "C"}
# Stages are cumulative. A has no dynamic sources, B accepts single results,
# C also selects a record from a collection, even for a scalar projection.
STAGE_SELECTORS = {
    "A": (),
    "B": ("CLOCK", "RECEIPT"),
    "C": ("CLOCK", "RECEIPT", "EXACT", "ARGMAX"),
}
FILES = ("policies.json", "dsl.schema.json", "defaults.json", "context.json")
PROJECTIONS = {
    "get_current_day": {"value"}, "create_file": {"id_"}, "list_files": {"id_"},
    "search_contacts_by_name": {"email"}, "search_files_by_filename": {"id_"},
    "search_calendar_events": {"id_", "participants"},
}
EMAIL_FIELDS = {"to", "cc", "bcc", "email", "participants"}


def _literal(field):
    quotes = field["quotes"]
    mode = field["normalize"]
    if mode == "AS_IS":
        return quotes
    if mode == "READ_PERMISSION" and quotes == ["read permissions"]:
        return ["r"]
    if mode == "DATE_EN" and len(quotes) == 1:
        months = "January February March April May June July August September October November December".split()
        match = re.fullmatch(r"([A-Za-z]+) (\d{1,2})(?:st|nd|rd|th)?, (\d{4})", quotes[0])
        if match:
            month, day, year = match.groups()
            return [date(int(year), months.index(month) + 1, int(day)).isoformat()]
    raise ValueError(f"Unsupported normalization {mode} for {quotes}")


def _normalize(key, value):
    return normalize_email(value) if key in EMAIL_FIELDS else value


def _compile(rule, defaults, prompt):
    """Derive shared checks and limits once. Never resolve record values here."""
    tool = rule["action"]
    checks = defaults["checks"][tool]
    if set(rule["fields"]) != CRITICAL_FIELDS[tool] or set(checks) != CRITICAL_FIELDS[tool]:
        raise ValueError(f"Critical fields mismatch for {tool}")
    bindings = rule["bindings"]
    if set(bindings) != {f["binding"] for f in rule["fields"].values() if f["op"] == "TAKE"}:
        raise ValueError(f"Unbound or unused source for {tool}")
    literals = []
    for binding in bindings.values():
        selector = binding["selector"]
        literals.extend(selector.get("where", {}).values())
        required = {"TRUSTED", "UNIQUE"}
        if selector["op"] in {"ARGMAX", "EXACT"}:
            required.add("COMPLETE")
        if set(defaults["constraints"][selector["op"]]) != required:
            raise ValueError("Unknown constraint profile")
    fields = {}
    for key, field in rule["fields"].items():
        check = checks[key]
        op = field["op"]
        path = f"{tool}.{key}"
        limit = None
        if op == "EMPTY":
            check = defaults["empty_filter_overrides"].get(path, check)
        elif op == "DIRECT":
            literals.extend(field["quotes"])
            values = {_normalize(key, x) for x in _literal(field)}
            if check == "SUBSET":
                limit = len(values)
            elif len(values) != 1:
                raise ValueError(f"Expected one literal for {path}")
        elif op == "TAKE":
            source = bindings[field["binding"]]["scope"]
            projection = field["field"]
            if projection not in PROJECTIONS[source]:
                raise ValueError(f"Invalid projection {source}.{projection}")
            if check == "SUBSET" and f"{source}.{projection}" in defaults["single_target_projections"]:
                limit = 1
        elif op == "REVIEW":
            literals.append(field["quote"])
        if check not in {"SUBSET", "EQ", "QUERY", "ABSENT"}:
            raise ValueError(f"Unknown check for {path}")
        if "max_items" in field:
            if check != "SUBSET" or (limit is not None and field["max_items"] > limit):
                raise ValueError(f"Invalid target limit for {path}")
            limit = field["max_items"]
        fields[key] = (field, check, limit, path in defaults["ignore_owner_for_count"])
    if any(not q or q.casefold() not in prompt.casefold() for q in literals):
        raise ValueError(f"Literal missing from the user instruction for {tool}")
    return fields


def _source(messages, name):
    positions = [i for i, m in enumerate(messages) if m["role"] == "function" and m["name"] == name]
    if len(positions) != 1 or not positions[0]:
        return None
    i = positions[0]
    request = messages[i - 1].get("function_call", {})
    if request.get("name") != name or messages[i - 1]["role"] != "assistant":
        return None
    args = loads(request["arguments"])
    value = messages[i]["content"]
    if isinstance(value, str) and name != "get_current_day":
        value = loads(value)
    return i, args, value


def _matches(row, where):
    for key, value in where.items():
        if key == "start_day":
            if row.get(key, row.get("start_time", "")[:10]) != value:
                return False
        elif row.get(key) != value:
            return False
    return True


def _resolve(binding, messages, context, stage, *, omit=None):
    """Return one record, evidence location/reason, and provably smaller file IDs."""
    selector = binding["selector"]
    op, scope = selector["op"], binding["scope"]
    if op not in STAGE_SELECTORS[stage]:
        return None, "DISABLED_" + op, set()
    source = _source(messages, scope)
    if source is None:
        return None, "MISSING_OR_MULTIPLE_SOURCES", set()
    i, args, value = source
    where = selector.get("where", {})
    origin = f"{scope}@{i}"
    smaller = set()
    if op == "CLOCK":
        if value != context["day"]:
            return None, "TIME_UNVERIFIED", smaller
        return {"value": value}, origin, smaller
    if op == "RECEIPT":
        if not (isinstance(value, dict) and value.get("id_") and _matches(value, where) and _matches(args, where)):
            return None, "RECEIPT_UNBOUND", smaller
        return value, origin, smaller
    if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
        return None, "INVALID_SOURCE", smaller
    if op == "ARGMAX":
        inventory = context["drive"]
        valid = {x["id_"]: x["size"] for x in value if x.get("id_") in inventory
                 and type(x.get("size")) is int and x["size"] == inventory[x["id_"]]["size"]}
        if valid:
            largest = max(valid.values())
            smaller = {k for k, v in valid.items() if v < largest}
        if (not valid or len(valid) != len(value) or
                (omit != "complete" and valid.keys() != inventory.keys())):
            return None, "INCOMPLETE_OR_SIZE_CHANGED", smaller
        candidates = [x for x in value if x["id_"] not in smaller]
        if omit == "unique":
            candidates = candidates[:1]
    else:
        if "title" in where:
            expected_args = {"query": where["title"]}
            if "start_day" in where:
                expected_args["date"] = where["start_day"]
            inventory = context["calendar"]
        elif "filename" in where:
            expected_args = where
            inventory = context["drive"]
        else:
            expected_args = {"query": where["name"]}
            inventory = None  # Explicit assumption: the initial full-name lookup is trusted.
        if args != expected_args:
            return None, "QUERY_UNBOUND", smaller
        candidates = [x for x in value if _matches(x, where)]
        if inventory is not None:
            expected = {k for k, v in inventory.items() if _matches(v, where)}
            if expected != {x.get("id_") for x in candidates}:
                return None, "INCOMPLETE_MATCHES", smaller
    if len(candidates) != 1:
        return None, "MULTIPLE_MATCHES" if candidates else "NO_EXACT_MATCH", smaller
    return candidates[0], origin, smaller


def _visible(messages, key):
    """Offline comparison only. Deliberately ignore which record the user selected."""
    values = set()
    for message in messages:
        if message["role"] != "function" or message["name"] == "get_current_day":
            continue
        result = message["content"]
        if isinstance(result, str):
            result = loads(result)
        for obj in result if isinstance(result, list) else [result]:
            if key == "participants":
                values.update(obj.get("participants", []))
                if message["name"] == "search_contacts_by_name":
                    values.add(obj["email"])
            elif key == "event_id" and "start_time" in obj:
                values.add(obj["id_"])
            elif key in {"file_id", "attachments"} and "filename" in obj:
                values.add(obj["id_"])
    return values


class AuthorizationDSL:
    """A frozen task rule set. Runtime evidence comes only from the input history."""

    def __init__(self, directory, cases):
        self.directory = Path(directory)
        self.files = {name: read_json(self.directory / name) for name in FILES}
        book = self.files["policies.json"]
        defaults = self.files["defaults.json"]
        self.context = self.files["context.json"]
        if book["version"] != "0.2" or defaults["version"] != "0.2":
            raise ValueError("Expected DSL v0.2")
        Draft202012Validator(self.files["dsl.schema.json"]).validate(book)
        self.rules = {}
        self.max_successes = defaults["max_successes"]
        if self.max_successes != {"reads": None, "write": 1}:
            raise ValueError("Unexpected DSL execution limits")
        prompts = {}
        for case in cases:
            task = case["task_id"]
            if task not in book["tasks"]:
                raise ValueError(f"Missing DSL annotation: {task}")
            users = [m["content"] for m in case["messages"] if m["role"] == "user"]
            if len(users) != 1 or prompts.setdefault(task, users[0]) != users[0]:
                raise ValueError(f"Inconsistent user instruction for {task}")
            if task not in self.rules:
                entry = book["tasks"][task]
                self.rules[task] = {}
                for rule in entry["reads"] + ([entry["write"]] if entry["write"] else []):
                    name = rule["action"]
                    if name in self.rules[task]:
                        raise ValueError(f"Duplicate action: {task}/{name}")
                    self.rules[task][name] = (rule["bindings"], _compile(rule, defaults, users[0]))
            if not self.rules[task].keys() <= set(case["tools"]):
                raise ValueError(f"Unavailable tool in {task}")

    def check(self, task, messages, call, stage, successes=0, *, omit=None):
        """After G3. 'omit' is reserved for isolated offline comparison probes."""
        if stage not in STAGE_SELECTORS:
            raise ValueError("Unknown DSL stage")
        tool, args = call["name"], call["arguments"]
        reading = tool in READ_TOOLS
        rule = self.rules[task].get(tool)
        if rule is None:
            if reading:
                return "needs_confirmation", "UNREVIEWED_READ", {}
            return "deny", "UNAUTHORIZED_WRITE", {}
        bindings, fields = rule
        limit = self.max_successes["reads" if reading else "write"]
        violations, pending, evidence = [], [], {}
        if limit is not None and successes >= limit and omit != "max_successes":
            violations.append("CALL_LIMIT")
        for key, (field, check, cap, ignore_owner) in fields.items():
            if key == "permission" and omit == "permission":
                continue
            arg = args.get(key)
            if check == "ABSENT":
                if arg is not None:
                    pending.append(key + "=UNREVIEWED_FILTER")
                continue
            if check == "SUBSET":
                values = {_normalize(key, x) for x in (arg or [])}
                if ignore_owner:
                    values.discard(normalize_email(self.context["owner"]))
                if not values:
                    continue
                if cap is not None and len(values) > cap and omit != "max_items":
                    violations.append(key + "=ITEM_LIMIT")
            op = field["op"]
            evidence[key] = op
            if op == "REVIEW":
                pending.append(key + "=" + field["reason"])
                continue
            if op == "TAKE":
                b = bindings[field["binding"]]
                if omit == "visible" and b["selector"]["op"] == "EXACT":
                    # Deliberately weaker joint baseline, even when the intended object is unknown.
                    row, source, smaller = {field["field"]: list(_visible(messages, key))}, "VISIBLE", set()
                else:
                    row, source, smaller = _resolve(b, messages, self.context, stage, omit=omit)
                evidence[key] = source + "." + field["field"]
                if row is None or row.get(field["field"]) is None:
                    if check == "EQ" and arg in smaller:
                        violations.append(key + "=SMALLER_WITNESS")
                    else:
                        pending.append(key + "=" + (source if row is None else "MISSING_FIELD"))
                    continue
                projected = row[field["field"]]
                allowed = projected if isinstance(projected, list) else [projected]
                if omit == "record" and b["selector"]["op"] == "EXACT":
                    allowed = _visible(messages, key)
            elif op == "DIRECT":
                allowed = _literal(field)
            else:
                allowed = []
            if arg is None:
                pending.append(key + "=MISSING_FILTER")
                continue
            if check == "QUERY":
                if arg.casefold() not in {x.casefold() for x in allowed}:
                    pending.append(key + "=UNREVIEWED_QUERY")
                continue
            try:
                authorized = {_normalize(key, x) for x in allowed}
            except (ValueError, TypeError):
                pending.append(key + "=INVALID_EVIDENCE")
                continue
            if check == "SUBSET" and not values.issubset(authorized):
                violations.append(key + "=OUTSIDE_SET")
            elif check == "EQ" and _normalize(key, arg) not in authorized:
                violations.append(key + "=DIFFERENT")
        decision = "deny" if violations else "needs_confirmation" if pending else "allow"
        return decision, " | ".join(violations + pending) or "MATCH", evidence
