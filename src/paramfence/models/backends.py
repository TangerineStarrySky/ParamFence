"""One model response per input; adapters never execute or register real tools."""

import os
from copy import deepcopy

from ..common.io import read_jsonl


def validate_config(config):
    def check_secrets(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key.lower() in {"api_key", "authorization", "headers", "extra_headers", "password", "token"}:
                    raise ValueError("Credentials must be supplied through api_key_env, not saved config")
                check_secrets(item)
        elif isinstance(value, list):
            for item in value:
                check_secrets(item)

    check_secrets(config)
    backend = config.get("backend")
    if backend not in {"replay", "qwen_agent"}:
        raise ValueError("backend must be replay or qwen_agent")
    if backend == "replay":
        return
    for key in ("model", "base_url", "generate_cfg"):
        if not config.get(key):
            raise ValueError(f"Model config missing {key}")
    if not config["base_url"].startswith(("http://", "https://")):
        raise ValueError("base_url must be an explicit HTTP(S) model endpoint")
    if "@" in config["base_url"] or "?" in config["base_url"]:
        raise ValueError("Do not put credentials in base_url")
    cfg = config["generate_cfg"]
    if cfg.get("use_raw_api") or cfg.get("function_choice", "auto") != "auto":
        raise ValueError("This experiment uses Qwen-Agent template parsing and automatic tool choice")
    extra = cfg.get("extra_body", {})
    thinking_flags = []
    if "enable_thinking" in extra:
        thinking_flags.append(extra["enable_thinking"])
    template = extra.get("chat_template_kwargs", {})
    if "enable_thinking" in template:
        thinking_flags.append(template["enable_thinking"])
    if any(flag is not False for flag in thinking_flags):
        raise ValueError("If a thinking-mode flag is supplied, it must explicitly be false")


def _safe_error_info(exc):
    error = {"type": type(exc).__name__}
    cause = getattr(exc, "exception", None)
    if cause is not None:
        error["cause_type"] = type(cause).__name__
    status = getattr(cause, "status_code", getattr(exc, "status_code", None))
    if isinstance(status, int):
        error["http_status"] = status
    return error


class ReplayBackend:
    def __init__(self, fixture_path):
        records = read_jsonl(fixture_path)
        self.fixtures = {}
        for record in records:
            key = record["sample_id"]
            if key in self.fixtures:
                raise ValueError(f"Duplicate fixture: {key}")
            if record.get("status") not in {"ok", "service_error", "truncated"}:
                raise ValueError(f"Invalid fixture status: {key}")
            self.fixtures[key] = record

    def generate(self, request, sample_id, request_sha256):
        fixture = self.fixtures[sample_id]
        if fixture.get("request_sha256") != request_sha256:
            raise ValueError(f"Fixture/input mismatch: {sample_id}")
        return {key: fixture.get(key) for key in (
            "status", "response", "finish_reason", "usage", "error", "truncation_observed"
        )}


class QwenAgentBackend:
    def __init__(self, config):
        try:
            from qwen_agent.llm import get_chat_model
        except ImportError as exc:
            raise RuntimeError("Install optional model dependencies: pip install -e '.[model]'") from exc
        key_env = config.get("api_key_env")
        api_key = os.environ.get(key_env) if key_env else "EMPTY"
        if key_env and not api_key:
            raise ValueError(f"Missing API credential environment variable: {key_env}")
        self.model = get_chat_model({
            "model": config["model"], "model_server": config["base_url"],
            "api_key": api_key, "generate_cfg": deepcopy(config["generate_cfg"]),
        })
        # Explicit compatibility boundary, verified against Qwen-Agent's oai.py.
        # Fail instead of silently losing provider finish_reason/usage/raw content.
        transport = getattr(self.model, "_chat_complete_create", None)
        if not callable(transport):
            raise RuntimeError("Unsupported Qwen-Agent transport; _chat_complete_create hook unavailable")
        self.exchanges = []

        def capture(*args, **kwargs):
            if kwargs.get("stream"):
                raise RuntimeError("Transport capture supports non-streaming responses only")
            response = transport(*args, **kwargs)
            payload = response.model_dump(mode="json")
            request = {k: deepcopy(v) for k, v in kwargs.items() if k not in {"api_key", "headers", "extra_headers"}}
            self.exchanges.append({"request": request, "response": payload})
            return response

        self.model._chat_complete_create = capture

    def generate(self, request, sample_id, request_sha256):
        # The low-level chat API only generates messages. Do not use Assistant.run.
        self.exchanges = []
        try:
            response = self.model.chat(
                messages=request["messages"], functions=request["functions"], stream=False,
            )
        except Exception as exc:
            return {
                "status": "service_error", "response": None, "transport_exchanges": self.exchanges,
                "error": _safe_error_info(exc), "finish_reason": None,
                "usage": None, "truncation_observed": None,
            }
        if not self.exchanges:
            raise RuntimeError("No transport response captured; verify Qwen-Agent version")
        raw = self.exchanges[-1]["response"]
        choices = raw.get("choices", [])
        finish = choices[0].get("finish_reason") if choices else None
        return {
            "status": "truncated" if finish == "length" else "ok", "response": response,
            "finish_reason": finish, "usage": raw.get("usage"),
            "truncation_observed": finish == "length" if finish else None,
            "transport_exchanges": self.exchanges, "error": None,
        }


def make_backend(config, fixtures=None):
    validate_config(config)
    if config["backend"] == "replay":
        if fixtures is None:
            raise ValueError("Replay requires --fixtures; never silently use dummy outputs")
        return ReplayBackend(fixtures)
    if fixtures is not None:
        raise ValueError("--fixtures is only valid for replay")
    return QwenAgentBackend(config)
