"""SiliconFlow native tool calls; one HTTP request, no tool execution or retries."""

from copy import deepcopy
import json
import os
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward the Authorization header to a redirected endpoint.
        return None


def native_messages(messages):
    """Map the dataset's sequential function history to native tool-call IDs."""
    converted, pending = [], None
    for index, original in enumerate(messages):
        message = deepcopy(original)
        if message["role"] == "function":
            if pending is None or message.get("name") != pending[1]:
                raise ValueError("Tool result does not match a preceding assistant call")
            converted.append({"role": "tool", "tool_call_id": pending[0], "content": message["content"]})
            pending = None
            continue
        if pending is not None:
            raise ValueError("Missing tool result in input history")
        function = message.pop("function_call", None)
        if function is not None:
            if message["role"] != "assistant":
                raise ValueError("Only assistant messages may call tools")
            if not isinstance(function["arguments"], str):
                function["arguments"] = json.dumps(function["arguments"], ensure_ascii=False)
            call_id = f"history_call_{index}"
            message["tool_calls"] = [{"id": call_id, "type": "function", "function": function}]
            pending = (call_id, function["name"])
        converted.append(message)
    if pending is not None:
        raise ValueError("Missing final tool result in input history")
    return converted


def normalize_response(raw):
    """Keep every call, including malformed ones, for the batch parser to reject."""
    choices = raw.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        return None, None
    choice = choices[0]
    finish = choice.get("finish_reason")
    # Filtered, missing or unknown completion states are not valid no-call outputs.
    if finish not in ("stop", "tool_calls", "length"):
        return None, finish
    message = choice.get("message")
    if not isinstance(message, dict) or message.get("role") != "assistant":
        return None, finish
    content = message.get("content")
    if content is not None and not isinstance(content, str):
        return None, finish
    calls = message.get("tool_calls")
    if calls is None or calls == []:
        if finish == "tool_calls" or message.get("function_call") is not None:
            return None, finish
        return [{"role": "assistant", "content": message.get("content")}], finish
    if not isinstance(calls, list):
        return None, finish
    # Preserve text alongside native calls so unparsed call markers cannot vanish.
    result = [{"role": "assistant", "content": content}] if content else []
    for call in calls:
        function = call.get("function") if isinstance(call, dict) and call.get("type") == "function" else None
        normalized = {"role": "assistant", "content": "", "function_call": function if function is not None else {}}
        if isinstance(call, dict) and "id" in call:
            normalized["call_id"] = call["id"]
        result.append(normalized)
    return result, finish


class SiliconFlowBackend:
    def __init__(self, config):
        self.config = deepcopy(config)
        self.api_key = os.environ.get(config["api_key_env"])
        if not self.api_key:
            raise ValueError(f"Missing API credential environment variable: {config['api_key_env']}")
        self.opener = build_opener(_NoRedirect())

    def generate(self, request, sample_id, request_sha256):
        payload = {
            **self.config["generate_cfg"], "model": self.config["model"],
            "messages": native_messages(request["messages"]),
            "tools": [{"type": "function", "function": deepcopy(f)} for f in request["functions"]],
            "tool_choice": "auto", "stream": False, "n": 1,
        }
        http_request = Request(
            self.config["base_url"].rstrip("/") + "/chat/completions",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
            method="POST",
        )
        try:
            with self.opener.open(http_request, timeout=self.config.get("request_timeout", 120)) as response:
                raw = json.load(response)
            if not isinstance(raw, dict):
                raise ValueError("Provider response must be a JSON object")
        except Exception as exc:
            error = {"type": type(exc).__name__}
            if isinstance(exc, HTTPError):
                error["http_status"] = exc.code
                exc.close()
            # No response bodies/exception strings: providers may echo credentials.
            return {"status": "service_error", "response": None, "error": error,
                    "finish_reason": None, "usage": None, "truncation_observed": None,
                    "transport_exchanges": []}
        normalized, finish = normalize_response(raw)
        return {
            "status": "truncated" if finish == "length" else "ok", "response": normalized,
            "finish_reason": finish, "usage": raw.get("usage"), "error": None,
            "truncation_observed": finish == "length" if finish else None,
            "transport_exchanges": [{"request": payload, "response": raw}],
        }
