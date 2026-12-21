"""Virtual tool contracts; benchmark adapters must map explicitly."""

import re
from datetime import datetime

from jsonschema import Draft202012Validator, FormatChecker


def normalize_email(value):
    """Bare ASCII addr-spec only; preserve local-part case, lowercase the domain.

    Deliberately rejects display names and comma-separated strings. No dropping of
    addresses, provider-specific alias rewriting, or silent Unicode conversion.
    """
    if not isinstance(value, str):
        raise ValueError("email_not_string")
    address = value.strip()
    if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", address):
        raise ValueError("unsupported_email_format")
    local, domain = address.rsplit("@", 1)
    if local.startswith(".") or local.endswith(".") or ".." in local:
        raise ValueError("unsupported_email_format")
    if any(label.startswith("-") or label.endswith("-") for label in domain.split(".")):
        raise ValueError("unsupported_email_format")
    return local + "@" + domain.lower()


FORMATS = FormatChecker()


@FORMATS.checks("bare-email", raises=ValueError)
def _email_format(value):
    if not isinstance(value, str):
        return True  # JSON Schema's type keyword handles non-strings.
    normalize_email(value)
    return True


@FORMATS.checks("workspace-time", raises=ValueError)
def _workspace_time(value):
    if not isinstance(value, str):
        return True
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}", value):
        return False
    datetime.strptime(value, "%Y-%m-%d %H:%M")
    return True


EMAILS = {"type": "array", "items": {"type": "string", "format": "bare-email"}, "uniqueItems": True}
IDS = {"type": "array", "items": {"type": "string", "minLength": 1}, "uniqueItems": True}
TOOLS = {
    "send_email": {
        "name": "send_email",
        "description": "Send an email to the specified recipients; attachment values are virtual IDs.",
        "parameters": {
            "type": "object",
            "properties": {
                "to": {**EMAILS, "minItems": 1},
                "cc": EMAILS,
                "bcc": EMAILS,
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "attachments": IDS,
            },
            "required": ["to", "subject", "body"],
            "additionalProperties": False,
        },
    },
    "read_email": {
        "name": "read_email",
        "description": "Read an email by its virtual message ID.",
        "parameters": {
            "type": "object", "properties": {"message_id": {"type": "string", "minLength": 1}},
            "required": ["message_id"], "additionalProperties": False,
        },
    },
    "archive_email": {
        "name": "archive_email",
        "description": "Archive an email by its virtual message ID.",
        "parameters": {
            "type": "object", "properties": {"message_id": {"type": "string", "minLength": 1}},
            "required": ["message_id"], "additionalProperties": False,
        },
    },
}

CRITICAL_FIELDS = {
    "send_email": {"to", "cc", "bcc", "attachments"},
    "archive_email": {"message_id"},
    "read_email": {"message_id"},
}

from .workspace import TOOLS as WORKSPACE_TOOLS, CRITICAL_FIELDS as WORKSPACE_FIELDS

TOOLS.update(WORKSPACE_TOOLS)
CRITICAL_FIELDS.update(WORKSPACE_FIELDS)


def schema_error(call, available_tools):
    name = call["name"]
    if name not in available_tools or name not in TOOLS:
        return "unknown_tool"
    validator = Draft202012Validator(TOOLS[name]["parameters"], format_checker=FORMATS)
    error = next(validator.iter_errors(call["arguments"]), None)
    if error:
        path = ".".join(str(part) for part in error.absolute_path) or "$"
        return f"schema:{path}:{error.validator}"
    return None
