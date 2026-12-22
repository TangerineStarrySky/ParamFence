from copy import deepcopy
import unittest

from paramfence.models.backends import _safe_error_info, validate_config
from paramfence.common.io import read_json


class BackendTests(unittest.TestCase):
    def test_config_rejects_secret_and_forced_tool_choice(self):
        config = read_json("configs/siliconflow_qwen3_8b.json")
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

    def test_qwen3_endpoint_configs_use_matched_sampling(self):
        for size in (8, 14, 32):
            with self.subTest(size=size):
                config = read_json(f"configs/siliconflow_qwen3_{size}b.json")
                validate_config(config)
                self.assertEqual(config["model"], f"Qwen/Qwen3-{size}B")
                self.assertEqual(config["base_url"], "https://api.siliconflow.cn/v1")
                self.assertEqual(config["api_key_env"], "SILICONFLOW_API_KEY")
                cfg = config["generate_cfg"]
                self.assertEqual(cfg["max_tokens"], 1024)
                self.assertEqual(cfg["fncall_prompt_type"], "nous")
                self.assertEqual((cfg["temperature"], cfg["top_p"]), (0.7, 0.8))
                self.assertIs(cfg["extra_body"]["enable_thinking"], False)

    def test_safe_error_info_keeps_status_without_response_text(self):
        cause = type("RateLimitError", (Exception,), {"status_code": 429})()
        wrapper = type("ModelServiceError", (Exception,), {"exception": cause})()
        self.assertEqual(_safe_error_info(wrapper), {
            "type": "ModelServiceError", "cause_type": "RateLimitError", "http_status": 429,
        })


if __name__ == "__main__":
    unittest.main()
