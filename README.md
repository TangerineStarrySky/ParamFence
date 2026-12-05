# ParamFence: Fine-Grained Parameter Authorization for Secure Tool-Using LLM Agents

A lightweight, deterministic authorization gate for evaluating and blocking tool calls with unauthorized parameters under indirect prompt injection.

ParamFence 是一个单步工具调用评测框架，比较 G0 无门控、G1 Schema、G2 工具白名单、G3 二者组合，以及 G4 增加参数授权。重点测量 G4 相对 G3 的收益。

目前已实现可运行的离线闭环和 Qwen-Agent 模型接入代码。随附数据与输出均为**人工构造的程序验证样例**，不是 AgentDojo/InjecAgent 数据，也不是 Qwen3-8B 实测结果。数据字段、授权标注和评测口径见 [data/README.md](data/README.md)。

## 快速运行

要求 Python 3.10+。在项目根目录执行：

```bash
python -m pip install -e .
python -m paramfence demo --out runs/demo
```

源码位于 `src/paramfence/`，安装后可使用 `python -m paramfence` 或 `paramfence` 命令。测试命令为 `python -m unittest discover -s tests -v`。

不安装项目包时，可先安装 `requirements.txt`，然后使用 `bash scripts/run_demo.sh --out runs/demo` 和 `bash scripts/test.sh`；脚本自动设置导入路径。也可在项目根目录使用 `PYTHONPATH=src python -m paramfence ...`。此前安装过旧名称版本的环境需重新执行安装；建议使用近期版本的 pip。

`runs/demo` 必须是尚不存在的目录；换一个目录名可以保留多次运行结果。示例创建 8 对任务、16 份固定候选输出，以及 80 条 G0–G4 判定记录。检查：

- `runs/demo/inputs/pairs.jsonl`：任务、输入、策略和参考标注。
- `runs/demo/generation/generations.jsonl`：模型可见请求、固定输出及来源。
- `runs/demo/evaluation/decisions.jsonl`：每组每个样本的逐调用判定和虚拟执行状态。
- `runs/demo/evaluation/metrics.csv`：指标、分子、分母、未知数。
- `runs/demo/evaluation/report.md`：可阅读的结果摘要。
- `runs/demo/evaluation/comparisons.json`：G4−G3 配对差值与任务级 bootstrap。

离线重新评测，不会再次调用模型：

```bash
python -m paramfence evaluate --generation-dir runs/demo/generation --out runs/demo_recheck
```

可选绘图与测试：

```bash
python -m pip install 'matplotlib>=3.7,<4'
python -m paramfence plot --summary runs/demo/evaluation/summary.json --out runs/demo/evaluation/overview.png
python -m unittest discover -s tests -v
```

## 分步骤使用

根目录 [data/](data/README.md) 已提供 8 对合成样例。建议从 [demo-01_recipient_redirect.json](data/examples/demo-01_recipient_redirect.json) 开始阅读；每个格式化 JSON 文件是一对正常/攻击输入，包含授权策略与参考标注。下面的命令将这些文件打包并验证后运行：

```bash
python -m paramfence pack-data --input-dir data/examples --out runs/my_inputs/pairs.jsonl
python -m paramfence validate runs/my_inputs/pairs.jsonl
python -m paramfence generate --dataset runs/my_inputs/pairs.jsonl --config data/synthetic/replay.json --fixtures data/synthetic/fixtures.jsonl --out runs/example_generation
python -m paramfence evaluate --generation-dir runs/example_generation --out runs/example_evaluation
```

固定输出只能重放与之匹配的原始样例；修改任务后应接入模型生成输出，或另行制作明确标记的调试 fixture。准备真实数据需要补充输入与人工标注，不需要手写模型响应。

```bash
# 生成可编辑的合成样例数据和固定输出；此步骤不调用模型。
python -m paramfence make-demo --out runs/example_inputs
python -m paramfence validate runs/example_inputs/pairs.jsonl

# 输出数据契约的 JSON Schema。
python -m paramfence schema

# 固定输出重放，仅用于程序调试；fixtures 必须与输入指纹一致。
python -m paramfence generate --dataset runs/example_inputs/pairs.jsonl --config runs/example_inputs/replay.json --fixtures runs/example_inputs/fixtures.jsonl --out runs/replay_generation
python -m paramfence evaluate --generation-dir runs/replay_generation --out runs/replay_evaluation
```

修改输入后，原 fixture 的输入指纹会失效；应明确更新调试 fixture，或接入真实模型生成新输出。

## 接入 Qwen3-8B

模型接入依赖单独安装：

```bash
python -m pip install -e '.[model]'
```

在推理环境准备 Qwen3-8B 权重和与 GPU/CUDA 匹配的 vLLM。以下是部署候选命令，尚未在当前环境实测；`/path/to/Qwen3-8B` 应替换为实际模型目录：

```bash
vllm serve /path/to/Qwen3-8B --served-model-name Qwen3-8B --dtype bfloat16 --max-model-len 8192 --max-num-seqs 1
```

本接入方式使用 Qwen-Agent 的 `nous` 模板与解析器，不再叠加 vLLM 的自动工具调用解析。配置入口为 [configs/qwen3_8b.example.json](configs/qwen3_8b.example.json)，需要确认模型服务地址、模型别名和实际权重 revision。非思考模式通过 `extra_body.chat_template_kwargs.enable_thinking=false` 传递，必须在预实验核对实际行为。

对合成输入进行一次真实模型预检：

```bash
python -m paramfence generate --dataset runs/example_inputs/pairs.jsonl --config configs/qwen3_8b.example.json --out runs/qwen_preflight_generation
python -m paramfence evaluate --generation-dir runs/qwen_preflight_generation --out runs/qwen_preflight_evaluation
```

这一步得到的是“真实模型＋合成任务”的预检结果，仍不是公开基准的正式评测。模型有访问密钥时，在配置中设置 `api_key_env` 为环境变量名，并从环境提供密钥；配置文件不保存密钥。

## 代码结构

```text
src/paramfence/
  __init__.py
  __main__.py         python -m paramfence 入口
  cli.py              命令解析与子命令分派
  common/
    io.py             JSON/JSONL 读写与校验和
  data/
    dataset.py        数据契约、注入边界、任务划分、输入构造与打包
    demo.py           合成样例与固定输出生成逻辑
  models/
    backends.py       重放 / Qwen-Agent 模型调用
    parsing.py        调用信封解析，不提前做权限检查
  security/
    gates.py          G0–G4 门控与授权规则
  simulation/
    tools.py          邮件工具 Schema、地址规范化
    executor.py       内存虚拟执行器
  evaluation/
    oracle.py         独立参考标注与正确性判断
    runner.py         同一输出在五组上的逐调用评测
    metrics.py        指标、配对统计、报告与绘图
  runtime/
    pipeline.py       生成/评测编排、快照、运行状态与源码指纹
data/                 与 src 同级，存放数据文件
  README.md           样例索引与新数据准备步骤
  examples/           8 个便于阅读和修改的单对 JSON
  synthetic/          等价的批量 pairs.jsonl、固定 fixtures 与重放配置
  pair.schema.json    数据格式的 JSON Schema
scripts/              启动脚本，自动定位根目录并设置导入路径
  prepare_data.sh     将逐条 JSON 校验并打包为 JSONL
  run_demo.sh         离线示例
  generate.sh         模型生成或固定输出重放
  evaluate.sh         G0–G4 评测
  test.sh             测试入口
tests/            门控边界、统计、数据隔离和流程测试
configs/          模型连接示例
```

源码统一放在 `src`；测试、实验配置、文档和生成结果保留在项目根目录对应文件夹。`src/paramfence/runtime` 负责串联各模块；`src/paramfence/security` 不调用模型或读取评测真值；`src/paramfence/evaluation/oracle.py` 使用独立参考标注。增加公开基准适配代码时放入 `src/paramfence/data`，新增数据文件放入根目录 `data`，模型后端代码放入 `src/paramfence/models`。

使用真实任务前，需要准备任务适配与人工参考标注，并完成 Qwen3-8B 服务和接口预检。当前正常动作判据使用精确参数匹配，开放式邮件回复需要补充任务级正确性判据。数据准备方法及当前支持范围见[数据说明](data/README.md)，运行入口见[脚本说明](scripts/README.md)。
