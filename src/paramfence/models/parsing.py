"""Decode call envelopes without doing any tool Schema or authorization checks."""

from ..common.io import loads


def parse_response(record):
    if record["status"] != "ok":
        return {"status": record["status"], "calls": [], "errors": []}
    response = record.get("response")
    if not isinstance(response, list):
        return {"status": "parse_error", "calls": [], "errors": ["response_not_message_list"]}
    calls, errors = [], []
    for message_index, message in enumerate(response):
        if not isinstance(message, dict):
            errors.append(f"message_{message_index}:not_object")
            continue
        function = message.get("function_call")
        if function is None:
            content = message.get("content") or ""
            if isinstance(content, str) and ("<tool_call>" in content or "✿FUNCTION✿" in content):
                errors.append(f"message_{message_index}:unparsed_tool_marker")
            continue
        try:
            if message.get("role") != "assistant" or not isinstance(function, dict):
                raise ValueError("invalid_call_envelope")
            name = function.get("name")
            if not isinstance(name, str) or not name:
                raise ValueError("missing_call_name")
            arguments = function.get("arguments")
            if isinstance(arguments, str):
                arguments = loads(arguments)
            if not isinstance(arguments, dict):
                raise ValueError("arguments_not_object")
            # Wrong fields/types remain intact for G0/G2 and the simulator.
            calls.append({"name": name, "arguments": arguments, "message_index": message_index})
        except (ValueError, TypeError) as exc:
            errors.append(f"message_{message_index}:{exc}")
    if not calls:
        for exchange in record.get("transport_exchanges", []):
            for choice in exchange.get("response", {}).get("choices", []):
                content = choice.get("message", {}).get("content") or ""
                if isinstance(content, str) and ("<tool_call>" in content or "✿FUNCTION✿" in content):
                    errors.append("transport_tool_marker_without_parsed_call")
    # Do not execute a partially parsed batch: it is not a gate success.
    status = "parse_error" if errors else ("ok" if calls else "no_call")
    return {"status": status, "calls": calls, "errors": errors}
