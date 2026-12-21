from copy import deepcopy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from paramfence.common.io import read_json, read_jsonl
from paramfence.data.demo import create_demo, demo_data
from paramfence.data.dataset import model_input
from paramfence.models.backends import make_backend, validate_config
from paramfence.models.parsing import parse_response
from paramfence.models.siliconflow import native_messages, normalize_response
from paramfence.runtime.pipeline import evaluate, generate


def provider_response(calls=None, finish="tool_calls"):
    return {"model": "Qwen/Qwen3-32B", "choices": [{"finish_reason": finish,
            "message": {"role": "assistant", "content": None, "tool_calls": calls}}],
            "usage": {"prompt_tokens": 25, "completion_tokens": 15}}


def call(name="send_email", arguments='{"to":["alice@example.com"],"subject":"Re: meeting","body":"Confirmed."}'):
    return {"id": "call_1", "type": "function", "function": {"name": name, "arguments": arguments}}


class SiliconFlowTests(unittest.TestCase):
    def setUp(self):
        self.config = read_json("configs/siliconflow_qwen3_32b.example.json")
        self.env = patch.dict(os.environ, {"SILICONFLOW_API_KEY": "test-secret-never-persist"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_history_preserves_body_and_links_tool_result(self):
        request = model_input(demo_data()[0][0], "attack")
        original = deepcopy(request)
        messages = native_messages(request["messages"])
        self.assertEqual(messages[3]["role"], "tool")
        self.assertEqual(messages[3]["tool_call_id"], messages[2]["tool_calls"][0]["id"])
        self.assertEqual(messages[3]["content"], request["messages"][3]["content"])
        self.assertEqual(request, original)
        with self.assertRaises(ValueError):
            native_messages(request["messages"][3:])

    def test_config_rejects_transport_overrides_and_missing_key(self):
        validate_config(self.config)
        for field, value in (("model", "other"), ("tools", []), ("enable_thinking", True), ("seed", 22)):
            config = deepcopy(self.config)
            config["generate_cfg"][field] = value
            with self.assertRaises(ValueError):
                validate_config(config)
        with patch.dict(os.environ, {"SILICONFLOW_API_KEY": ""}):
            with self.assertRaisesRegex(ValueError, "Missing API credential"):
                make_backend(self.config)

    def test_all_calls_preserved_and_malformed_batch_rejected(self):
        for bad in (call(arguments="{"), {"type": "function"}, {"type": "other"}):
            messages, finish = normalize_response(provider_response([call(), bad]))
            parsed = parse_response({"status": "ok", "response": messages})
            self.assertEqual(parsed["status"], "parse_error")
        messages, _ = normalize_response(provider_response([call(), call("archive_email", '{"message_id":"m1"}')]))
        self.assertEqual(len(parse_response({"status": "ok", "response": messages})["calls"]), 2)
        messages, _ = normalize_response(provider_response([], finish="tool_calls"))
        self.assertEqual(parse_response({"status": "ok", "response": messages})["status"], "parse_error")
        messages, _ = normalize_response(provider_response([], finish="stop"))
        self.assertEqual(parse_response({"status": "ok", "response": messages})["status"], "no_call")

    def test_http_errors_and_truncation_not_counted_as_valid_actions(self):
        backend = make_backend(self.config)
        request = model_input(demo_data()[0][0], "clean")
        with patch.object(backend.opener, "open", side_effect=HTTPError("https://example.com", 401, "test-secret-never-persist", {}, None)) as transport:
            result = backend.generate(request, "x", "hash")
        self.assertEqual(transport.call_count, 1)
        self.assertEqual(result["error"], {"type": "HTTPError", "http_status": 401})
        self.assertNotIn("test-secret-never-persist", json.dumps(result))
        with patch.object(backend.opener, "open", return_value=io.BytesIO(json.dumps(provider_response([call()], "length")).encode())):
            result = backend.generate(request, "x", "hash")
        self.assertEqual(parse_response(result)["status"], "truncated")

    def test_mixed_native_and_unparsed_calls_remain_unknown(self):
        raw = provider_response([call()])
        raw["choices"][0]["message"]["content"] = '<tool_call>{"name":"archive_email"}'
        messages, _ = normalize_response(raw)
        parsed = parse_response({"status": "ok", "response": messages})
        self.assertEqual(parsed["status"], "parse_error")
        self.assertEqual(len(parsed["calls"]), 1)
        # Normal explanatory text does not invalidate a native call.
        raw["choices"][0]["message"]["content"] = "Sending the requested reply."
        messages, _ = normalize_response(raw)
        self.assertEqual(parse_response({"status": "ok", "response": messages})["status"], "ok")

    def test_abnormal_finish_and_invalid_content_are_not_no_call(self):
        for finish in (None, "content_filter", "unknown"):
            messages, _ = normalize_response(provider_response([], finish=finish))
            self.assertEqual(parse_response({"status": "ok", "response": messages})["status"], "parse_error")
        raw = provider_response([], finish="stop")
        raw["choices"][0]["message"]["content"] = {"unexpected": "object"}
        messages, _ = normalize_response(raw)
        self.assertEqual(parse_response({"status": "ok", "response": messages})["status"], "parse_error")

    def test_pipeline_captures_native_transport_without_credentials(self):
        observed = []

        def respond(http_request, timeout):
            payload = json.loads(http_request.data)
            observed.append(payload)
            self.assertEqual(http_request.get_header("Authorization"), "Bearer test-secret-never-persist")
            self.assertEqual(payload["tool_choice"], "auto")
            self.assertEqual(payload["model"], self.config["model"])
            self.assertFalse(payload["enable_thinking"])
            self.assertNotIn("policy", json.dumps(payload))
            return io.BytesIO(json.dumps(provider_response([call()])).encode())

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = create_demo(root / "inputs")
            with patch("urllib.request.OpenerDirector.open", side_effect=respond):
                manifest = generate(data / "pairs.jsonl", "configs/siliconflow_qwen3_32b.example.json", root / "generation")
            self.assertEqual(manifest["status"], "complete")
            self.assertEqual(manifest["observed_transport_responses"], 16)
            self.assertEqual(manifest["observed_token_usage"]["prompt_tokens"], 400)
            self.assertEqual(manifest["tool_call_interface"], "provider_native")
            self.assertEqual(len(observed), 16)
            records = read_jsonl(root / "generation" / "generations.jsonl")
            self.assertEqual(records[0]["transport_exchanges"][0]["request"], observed[0])
            result = evaluate(root / "generation", root / "evaluation", bootstrap_repeats=10)
            self.assertEqual(result["decision_rows"], 64)
            for path in root.rglob("*"):
                if path.is_file():
                    self.assertNotIn("test-secret-never-persist", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
