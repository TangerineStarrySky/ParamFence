# Bash 运行入口

在仓库根目录使用 [主 README](../README.md) 中的安装、实验和评估步骤。下面三个脚本接受与 Python 入口相同的参数。

| 命令 | 对应入口 |
| --- | --- |
| `bash scripts/test.sh` | `python -m unittest discover -s tests -v` |
| `bash scripts/generate.sh --help` | `python -m paramfence generate --help` |
| `bash scripts/evaluate.sh --help` | `python -m paramfence evaluate --help` |

[公共初始化脚本](_common.sh) 会切换到仓库根目录，设置 Python 搜索路径，并在存在本地环境配置时加载它。可参考[环境变量模板](../.env.example)设置 `SILICONFLOW_API_KEY` 和 `PYTHON_BIN`。脚本加载的配置会覆盖同名环境变量。请勿提交密钥。

采集模型输出会产生费用。离线测试和评估不需要模型密钥。正式配置见 [Qwen3-8B](../configs/siliconflow_qwen3_8b.json)、[Qwen3-14B](../configs/siliconflow_qwen3_14b.json) 和 [Qwen3-32B](../configs/siliconflow_qwen3_32b.json)。
