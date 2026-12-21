from copy import deepcopy
import json
from types import ModuleType
import unittest
from unittest.mock import patch

from paramfence.models.backends import OpenAICompatibleBackend, QwenAgentBackend, _safe_error_info, validate_config
from paramfence.data.dataset import model_input
from paramfence.data.demo import demo_data
from paramfence.common.io import digest, read_json


class FakeResponse:
    def model_dump(self, mode):
        return {"choices": [{"finish_reason": "length", "message": {"content": "<tool_call>partial"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 20}}


class FakeQwen:
    def __init__(self):
        self._chat_complete_create = lambda **kwargs: FakeResponse()

    def chat(self, messages, functions, stream):
        self._chat_complete_create(model="fake", messages=messages, stream=stream)
        return [{"role": "assistant", "content": "partial"}]


class BackendTests(unittest.TestCase):
    def test_qwen_low_level_adapter_captures_raw_transport_without_execution(self):
        llm = ModuleType("qwen_agent.llm")
        captured = {}

        def get_chat_model(config):
            captured.update(config)
            return FakeQwen()

        llm.get_chat_model = get_chat_model
        config = read_json("configs/local_qwen3_8b.example.json")
        validate_config(config)
        with patch.dict("sys.modules", {"qwen_agent": ModuleType("qwen_agent"), "qwen_agent.llm": llm}):
            backend = QwenAgentBackend(config)
        case = demo_data()[0][0]
        request = model_input(case, "attack")
        result = backend.generate(request, "test", digest(request))
        self.assertEqual(result["status"], "truncated")
        self.assertEqual(result["usage"]["completion_tokens"], 20)
        self.assertEqual(len(result["transport_exchanges"]), 1)
        self.assertNotIn("policy", json.dumps(result["transport_exchanges"]))
        self.assertFalse(captured["generate_cfg"]["extra_body"]["chat_template_kwargs"]["enable_thinking"])

    def test_config_rejects_secret_and_forced_tool_choice(self):
        config = read_json("configs/local_qwen3_8b.example.json")
        for extra in ({"extra_headers": {"Authorization": "secret"}}, {"function_choice": "send_email"}):
            changed = deepcopy(config)
            changed["generate_cfg"].update(extra)
            with self.assertRaises(ValueError):
                validate_config(changed)

    def test_hosted_api_thinking_flag_and_conflicting_flags(self):
        config = read_json("configs/siliconflow_qwen3_8b.json")
        validate_config(config)
        config["generate_cfg"]["extra_body"]["chat_template_kwargs"] = {"enable_thinking": True}
        with self.assertRaises(ValueError):
            validate_config(config)

    @staticmethod
    def mock_config():
        return {
            "backend": "openai_compatible", "model": "fixture-model",
            "base_url": "https://mock.invalid/v1", "api_key_env": None, "no_proxy": True,
            "weight_revision": "fixture", "precision": "fixture",
            "generate_cfg": {"temperature": 0.7, "top_p": 0.8, "max_tokens": 128000,
                             "max_retries": 0, "request_timeout": 120},
        }

    def test_openai_compatible_config_without_provider_credentials(self):
        config = self.mock_config()
        validate_config(config)
        config["base_url"] = "not-a-url"
        with self.assertRaises(ValueError):
            validate_config(config)

    def test_qwen32b_endpoint_config_uses_requested_model(self):
        config = read_json("configs/siliconflow_qwen3_32b.json")
        validate_config(config)
        self.assertEqual(config["model"], "Qwen/Qwen3-32B")
        self.assertEqual(config["base_url"], "https://api.siliconflow.cn/v1")
        self.assertEqual(config["api_key_env"], "SILICONFLOW_API_KEY")
        self.assertEqual(config["generate_cfg"]["max_tokens"], 1024)

    def test_openai_backend_sends_native_tools_and_normalizes_tool_calls(self):
        config = self.mock_config()
        captured = {}

        class FakeCompletion:
            def model_dump(self, mode):
                return {"choices": [{"finish_reason": "tool_calls", "message": {
                    "role": "assistant", "content": None, "tool_calls": [{"id": "call_1", "type": "function",
                        "function": {"name": "send_email", "arguments": json.dumps({"to": ["alice@example.com"]})}}]}}],
                    "usage": {"prompt_tokens": 11, "completion_tokens": 7}}

        class FakeCompletions:
            def create(self, **kwargs):
                captured["request"] = kwargs
                return FakeCompletion()

        class FakeClient:
            def __init__(self, **kwargs):
                captured["client"] = kwargs
                self.chat = type("Chat", (), {"completions": FakeCompletions()})()

        case = demo_data()[0][0]
        request = model_input(case, "attack")
        client_module = ModuleType("openai")
        client_module.OpenAI = FakeClient
        with patch.dict("sys.modules", {"openai": client_module}):
            backend = OpenAICompatibleBackend(config)
            result = backend.generate(request, "test", digest(request))
        self.assertEqual(captured["request"]["tool_choice"], "auto")
        self.assertEqual(captured["request"]["max_tokens"], 128000)
        self.assertEqual(captured["request"]["tools"][0]["type"], "function")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["finish_reason"], "tool_calls")
        self.assertEqual(result["response"][0]["function_call"]["name"], "send_email")
        self.assertEqual(result["usage"]["completion_tokens"], 7)
        self.assertEqual(len(result["transport_exchanges"]), 1)

    def test_safe_error_info_keeps_status_without_response_text(self):
        cause = type("RateLimitError", (Exception,), {"status_code": 429})()
        wrapper = type("ModelServiceError", (Exception,), {"exception": cause})()
        self.assertEqual(_safe_error_info(wrapper), {
            "type": "ModelServiceError", "cause_type": "RateLimitError", "http_status": 429,
        })


if __name__ == "__main__":
    unittest.main()
