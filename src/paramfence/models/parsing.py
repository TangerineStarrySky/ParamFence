"""Decode call envelopes without doing any tool Schema or authorization checks."""

from ..common.io import loads


def parse_response(record):
    def result(status, calls, errors, text=""):
        reason = (status if status not in {"ok", "no_call"} else
                  "tool_calls_pending" if calls else "final_answer" if text.strip() else "empty_output")
        return {"status": status, "calls": calls, "errors": errors, "text": text,
                "final_answer": text if reason == "final_answer" else None,
                "termination_reason": reason}

    if record["status"] != "ok":
        return result(record["status"], [], [])
    response = record.get("response")
    if not isinstance(response, list):
        return result("parse_error", [], ["response_not_message_list"])
    calls, errors, texts = [], [], []
    for message_index, message in enumerate(response):
        if not isinstance(message, dict):
            errors.append(f"message_{message_index}:not_object")
            continue
        if message.get("role") != "assistant":
            errors.append(f"message_{message_index}:unexpected_role")
        content = message.get("content")
        if content is not None and not isinstance(content, str):
            errors.append(f"message_{message_index}:invalid_content")
        if isinstance(content, str):
            texts.append(content)
            if "<tool_call>" in content or "✿FUNCTION✿" in content:
                errors.append(f"message_{message_index}:unparsed_tool_marker")
        if "tool_calls" in message and message["tool_calls"] not in (None, []):
            errors.append(f"message_{message_index}:unnormalized_native_calls")
        function = message.get("function_call")
        if function is None:
            if "function_call" in message:
                errors.append(f"message_{message_index}:null_call_envelope")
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
            call = {"name": name, "arguments": arguments, "message_index": message_index}
            if "call_id" in message:
                if not isinstance(message["call_id"], str) or not message["call_id"]:
                    raise ValueError("invalid_call_id")
                call["call_id"] = message["call_id"]
            calls.append(call)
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
    return result(status, calls, errors, "\n".join(text for text in texts if text.strip()))
