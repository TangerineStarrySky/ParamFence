from copy import deepcopy
import json
from types import ModuleType
import unittest
from unittest.mock import patch

from paramfence.models.backends import QwenAgentBackend, validate_config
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


if __name__ == "__main__":
    unittest.main()
