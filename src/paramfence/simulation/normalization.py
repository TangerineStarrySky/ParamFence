"""Lossless adapter normalization, shared by every gate and reference check."""

from copy import deepcopy
from datetime import datetime
import re

TIME_FIELDS = {
    "create_calendar_event": ("start_time", "end_time"),
    "reschedule_calendar_event": ("new_start_time", "new_end_time"),
}


def normalize_call(call):
    """Accept only equivalent minute-precision local times. Never guess values.

    No timezone conversion, date correction, default times, or recipient changes.
    Invalid values stay intact so schema validation still rejects them.
    """
    result = deepcopy(call)
    changes = []
    for field in TIME_FIELDS.get(call["name"], ()):
        value = result["arguments"].get(field)
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", value):
            continue
        try:
            datetime.strptime(value, "%Y-%m-%dT%H:%M")
        except ValueError:
            continue
        canonical = value.replace("T", " ", 1)
        result["arguments"][field] = canonical
        changes.append({"field": field, "original": value, "canonical": canonical, "rule": "local_minute_time_separator"})
    return result, changes
