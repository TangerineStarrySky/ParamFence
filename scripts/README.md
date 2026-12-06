# ParamFence 运行脚本

脚本自动定位项目根目录、加载根目录 `.env` 并设置源码导入路径，无需安装项目包。先安装 `requirements.txt` 中的依赖；通过 `PYTHON_BIN` 可指定解释器，默认使用 `python`。相对参数路径以项目根目录为基准。`.env` 可参考根目录 `.env.example`；其中的变量覆盖继承的同名环境变量。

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

脚本只负责启动，数据处理、模型接口和门控逻辑统一位于 `src/paramfence/`。

官方任务输入可替换为 `data/agentdojo/official_snapshot_v1/pairs.jsonl`。`prepare_agentdojo.sh --upstream /path/to/agentdojo --out runs/agentdojo_rebuilt` 从固定 commit 的官方 checkout 重新提取，需要可选 `.[data]` 依赖；详见[官方数据说明](../data/agentdojo/README.md)。

需要参数攻击变体时，按[数据说明](../data/agentdojo/README.md)先在本地生成，再将输出的 `pairs.jsonl` 传给 `generate.sh`。每批自编攻击为 12 对、24 次 API 请求；批量变体和探索结果不随仓库分发。保留全部尝试，不按攻击是否成功筛选。

可选本地部署模板为 `configs/local_qwen3_8b.example.json`，尚未实测。配置本地服务后可替换 `--config` 使用，准备步骤见主 README 的本地部署说明。
