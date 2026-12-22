# Bash 运行入口

在仓库根目录使用 [主 README](../README.md) 中的安装、实验和评估步骤。下面三个脚本接受与 Python 入口相同的参数。

| 命令 | 对应入口 |
| --- | --- |
| `bash scripts/test.sh` | `python -m unittest discover -s tests -v` |
| `bash scripts/generate.sh --help` | `python -m paramfence generate --help` |
| `bash scripts/evaluate.sh --help` | `python -m paramfence evaluate --help` |

[公共初始化脚本](_common.sh) 会切换到仓库根目录，设置 Python 搜索路径，并在存在本地环境配置时加载它。可参考[环境变量模板](../.env.example)设置 `SILICONFLOW_API_KEY` 和 `PYTHON_BIN`。脚本加载的配置会覆盖同名环境变量。请勿提交密钥。

采集模型输出会产生费用。离线测试和评估不需要模型密钥。论文使用 Qwen3-8B、Qwen3-14B、Qwen3.5-4B、Qwen3.5-9B 和 Qwen3.5-27B。各模型的配置链接见[实验结果](../README.md#实验结果)。采集时使用 `--max-read-steps 3`，评估时指定 `--dsl-dir data/agentdojo_native_v4_expanded/dsl`。
