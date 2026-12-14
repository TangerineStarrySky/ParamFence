# ParamFence 运行脚本

Bash 启动脚本自动定位项目根目录、加载根目录 `.env` 并设置源码导入路径，无需安装项目包。先安装 `requirements.txt` 中的依赖；通过 `PYTHON_BIN` 可指定解释器，默认使用 `python`。相对参数路径以项目根目录为基准。`.env` 可参考根目录 `.env.example`；其中的变量覆盖继承的同名环境变量。独立 Python 数据管线的用法见各子目录 README。

```bash
bash scripts/test.sh
bash scripts/run_demo.sh --out runs/demo
bash scripts/prepare_data.sh --input-dir data/examples --out runs/prepared/pairs.jsonl
bash scripts/generate.sh --dataset data/synthetic/pairs.jsonl --config data/synthetic/replay.json --fixtures data/synthetic/fixtures.jsonl --out runs/replay_generation
bash scripts/evaluate.sh --generation-dir runs/replay_generation --out runs/replay_evaluation
```

真实模型调用使用 `generate.sh`，选择 SiliconFlow 配置并去掉 `--fixtures`。运行前在 `.env` 中填写 `SILICONFLOW_API_KEY`。所有输出目录须为新路径。例如：

```bash
bash scripts/generate.sh --dataset data/synthetic/pairs.jsonl --config configs/siliconflow_qwen3_32b.example.json --out runs/qwen32_preflight
```

主模型为 SiliconFlow `Qwen/Qwen3-32B` 非思考模式，使用 `configs/siliconflow_qwen3_32b.example.json`。在 `.env` 中填写 `SILICONFLOW_API_KEY`（没有 `.env` 时也可直接导出环境变量），沿用已有 URL 和 key。无需 GPU 或可选模型依赖；环境配置和完整生成/评测命令见[主 README](../README.md#siliconflow-api无需部署-gpu)。8B 配置保留用于补充对照，运行时需显式传入相应 `--config` 并使用独立输出目录。

`src/paramfence/` 保留通用数据契约、模型接口和门控评测逻辑。基准专用的数据准备管线独立放在本目录下：

- [agentdojo/](agentdojo/README.md)：从固定版本提取 3 对官方开发样例。
- [injecagent/](injecagent/README.md)：InjecAgent 数据处理管线，当前标注流程位于 [annotation/](injecagent/annotation/README.md)。

官方任务输入可替换为 `data/agentdojo/official_snapshot_v1/pairs.jsonl`。`bash scripts/agentdojo/prepare.sh --upstream /path/to/agentdojo --out runs/agentdojo_rebuilt` 从固定 commit 的官方 checkout 重新提取，需要可选 `.[data]` 依赖；详见[官方数据说明](../data/agentdojo/README.md)。

可选本地部署模板为 `configs/local_qwen3_8b.example.json`，尚未实测。配置本地服务后可替换 `--config` 使用，准备步骤见主 README 的本地部署说明。

Windows 上测试 GLM 端点可运行 `powershell -NoProfile -File scripts/run_glm.ps1`。该脚本使用 `configs/glm53_flash.json`、禁用系统代理、默认 50 路并发，并依次执行生成、评测和绘图。服务限流时可通过 `-Concurrency` 降低并发；每个并发线程使用独立模型后端以隔离原始响应记录。GLM 直接使用 OpenAI 原生 `tools` 协议。

真实 Qwen 任务可用 `scripts/run_siliconflow.ps1`。首次运行会隐藏输入 API key，并保存为 Windows 用户环境变量 `SILICONFLOW_API_KEY`；以后运行自动读取，无需重启 Codex。需要更换已保存的 key 时传 `-ReplaceApiKey`，不要把 key 直接输入 PowerShell 命令行。传 `-ResumeFrom <generation目录>` 时，需匹配相同数据和模型配置；已成功输入复用原输出，只重试服务错误或截断输入。例：

```powershell
powershell -NoProfile -File scripts/run_siliconflow.ps1 -Dataset data/agentdojo_native_v4_expanded/pairs.jsonl -RunDir runs/qwen3_8b_native_v4_retry_c3 -Concurrency 3 -ResumeFrom runs/qwen3_8b_native_v4_c10_20261211/generation
```

脚本只负责启动，数据处理、模型接口和门控逻辑统一位于 `src/paramfence/`。
