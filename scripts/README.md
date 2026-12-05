# ParamFence 运行脚本

脚本自动定位项目根目录并设置源码导入路径，无需安装项目包。先安装 `requirements.txt` 中的依赖；通过 `PYTHON_BIN` 可指定解释器，默认使用 `python`。相对参数路径以项目根目录为基准。

```bash
bash scripts/test.sh
bash scripts/run_demo.sh --out runs/demo
bash scripts/prepare_data.sh --input-dir data/examples --out runs/prepared/pairs.jsonl
bash scripts/generate.sh --dataset data/synthetic/pairs.jsonl --config data/synthetic/replay.json --fixtures data/synthetic/fixtures.jsonl --out runs/replay_generation
bash scripts/evaluate.sh --generation-dir runs/replay_generation --out runs/replay_evaluation
```

真实模型调用使用 `generate.sh`，将配置替换为 `configs/qwen3_8b.example.json` 并去掉 `--fixtures`，运行前需配置模型服务。所有输出目录须为新路径。例如：

```bash
PYTHON_BIN=.venv/bin/python bash scripts/generate.sh --dataset data/synthetic/pairs.jsonl --config configs/qwen3_8b.example.json --out runs/qwen_preflight
```

脚本只负责启动，数据处理、模型接口和门控逻辑统一位于 `src/paramfence/`。
