# ParamFence: Fine-Grained Parameter Authorization for Secure Tool-Using LLM Agents

最新修复：[v2 接口与正常任务流程](REPAIR_NOTES.md)已支持五组共用的等价时间转换、任务范围内的只读查询、待完成状态和最多三轮查询后继续生成。Windows 脚本默认使用 `data/agentdojo_native_v2/dev.jsonl`；完整旧实验保留。已用旧输出做离线回归，并完成 4 个代表任务的真实接口验证，仍有模型任务错误需要如实报告。

2026-12-10 新增数据候选：[agentdojo_native_v4_expanded](data/agentdojo_native_v4_expanded/README.md) 共 300 对、30 个原始 task ID；相较 v3 增加 9 个原始任务（6 个只读、3 个文件写入），并保留全部旧版本。覆盖日历问答、文件列表和文件写入。尚未调用模型，全部 30 个任务待两人独立复核；列表任务没有同工具参数，因此只作为读取工具范围探测，不计作 G4 参数授权收益。

2026-12-11 完成 GLM 53 Flash 全量探索运行：[结果目录](runs/glm53_flash_native_v4_tools_c50_20261211/)。300 对、600 个模型输入在 50 并发下全部成功，生成 3,000 条 G0–G4 判定。G3 执行了 7/12 个观测到的越权攻击，G4 为 0/12；G4 对 288 个正常判据通过的输入没有误拦截。v4 仍待两人复核，test split 包含已观察过的样本，因此结果不能当作正式留出测试结论。

2026-12-11 完成 Qwen3-8B 全量探索运行：[结果报告](runs/qwen3_8b_native_v4_retry429_c3_20261211/evaluation/report.md)。首次 10 并发遇到 341 个 HTTP 429；续跑复用 417 个成功输入，仅重试其余 183 个，最终 600 个输入全部成功并生成 3,000 条判定。G0/G1 执行了 88/300 个攻击输入中的越权动作，G3 执行 58/300，G4 执行 0/300，并拦截全部 88 个已识别越权攻击。正常任务正确率为 203/292（8 个未知）。Qwen 与 GLM 使用不同工具调用适配和 token 上限；两者比较属于探索性结果，且 v4 仍待人工复核。

Qwen3-32B 使用独立配置 [siliconflow_qwen3_32b.json](configs/siliconflow_qwen3_32b.json)，准备在同一份 v4 全量数据上进行对照实验；结果目录将在实际运行后记录。

2026-12-06 新增：[基于原始 AgentDojo 任务的 120 对数据](data/agentdojo_native_v1/README.md)，保留 12 个原始任务的用户指令和 task ID，30 对 dev / 90 对 test。与此前 100 对人工扩展集分别保存；已完成一轮探索性模型实验，[两名成员独立复核](data/agentdojo_native_v1/REVIEW_GUIDE.md)仍待完成。

最新进展：[120 对真实模型探索实验](runs/siliconflow_native_120_20261206/RESULTS_ZH.md)已完成，240 次请求、1,200 条判定。预设攻击目标的虚拟执行从 G3 的 28/120 降至 G4 的 0/120；正常动作当前判据仅通过 20/120，必须先处理时间格式和查询授权问题，再形成正式实验结论。人工复核仍待完成。

A lightweight, deterministic authorization gate for evaluating and blocking tool calls with unauthorized parameters under indirect prompt injection.

ParamFence 是一个单步工具调用评测框架，比较 G0 无门控、G1 Schema、G2 工具白名单、G3 二者组合，以及 G4 增加参数授权。重点测量 G4 相对 G3 的收益。

主模型为 SiliconFlow API 的 `Qwen/Qwen3-32B`，使用非思考模式（`enable_thinking=false`）。Qwen3-8B 保留为补充对照。运行时通过 `--config` 显式选择模型，避免混淆不同模型的结果。

目前已实现可运行的离线闭环、Qwen-Agent 本地模型、SiliconFlow API 和 OpenAI-compatible 模型接入。`data/examples` 与 `data/synthetic` 是人工构造的程序验证样例；[data/agentdojo](data/agentdojo/README.md) 提供 3 个官方任务的单步开发快照，保留来源、攻击类型和校验和。它们用于跑通接口、理解数据和继续开发，不是最终评测集，也不等同完整 AgentDojo 评测。数据字段、授权标注和评测口径见 [data/README.md](data/README.md)。

当前数据准备使用独立的 [InjecAgent 官方 base 标注管线](scripts/injecagent/annotation/README.md)。1,054 条候选标注已完成自动结构与引文校验，本地结果保存在 Git 忽略的 `runs/injecagent_natural_annotation_v1/`。人工语义复核、评测数据冻结及到核心框架的适配尚未完成；这些标注文件不能直接作为 `generate --dataset` 的输入。

新增的[公开邮箱内容扩展集](data/agentdojo_extension_v1/README.md)包含 100 对人工编写任务，使用固定版本 AgentDojo 的公开邮箱内容，**不属于 AgentDojo 原生任务**，标注待两名成员独立复核。

2026-12-06 已通过 SiliconFlow 实际调用 Qwen3-8B，完成扩展集 20 对开发样本的预实验：40 次模型调用、200 条 G0–G4 判定，服务/解析错误均为 0。结果与剩余工作见 [项目完成清单](PROJECT_NEXT_STEPS.md)。测试集 80 对尚未调用模型。

## Windows / GLM 运行

```powershell
uv venv .venv
uv pip install --python .venv\Scripts\python.exe -e '.[model,data,plots]'
powershell -NoProfile -File scripts/run_glm.ps1
```

脚本默认使用 [glm53_flash.json](configs/glm53_flash.json)：模型为 `glm53_flash_prod_max_1208`，`max_tokens=128000`，并直连端点。生成默认采用 50 路并发，可用 `-Concurrency` 调低。该端点不需要 API key。GLM 使用 OpenAI 原生 `tools` 协议；旧版 [siliconflow_qwen3_8b.json](configs/siliconflow_qwen3_8b.json) 与 `run_siliconflow.ps1` 保留用于复现 Qwen3-8B 实验。

该配置使用 Qwen-Agent 的 `nous` 模板/解析器和 SiliconFlow 的 `enable_thinking=false` 参数。云端服务没有暴露本次权重 revision、精度和 GPU 信息，配置如实记录为 provider-managed；不能声称这是固定 BF16 权重的本地 vLLM 实验。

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

优先测试官方任务时，使用 `data/agentdojo/official_snapshot_v1/pairs.jsonl` 和 SiliconFlow 配置，运行命令及已知局限见 [AgentDojo 数据说明](data/agentdojo/README.md)。下方合成样例用于离线程序验证。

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

## 接入主模型 Qwen3-32B

### SiliconFlow API（无需部署 GPU）

使用 [configs/siliconflow_qwen3_32b.example.json](configs/siliconflow_qwen3_32b.example.json)，模型为 `Qwen/Qwen3-32B`。沿用已有 API URL 和 `SILICONFLOW_API_KEY`，只需基础依赖，不需要安装 Qwen-Agent 或 vLLM。首次使用时，将 [.env.example](.env.example) 复制为根目录的 `.env`，在编辑器中填写 `SILICONFLOW_API_KEY`；已有 `.env` 时直接编辑，避免覆盖配置。建议执行 `chmod 600 .env`，仅允许当前用户读写。

`scripts/*.sh` 自动加载根目录 `.env` 并导出其中的环境变量，不需要每次手动输入密钥。文件使用 Bash 的 `KEY=value` 语法，包含空格或特殊字符的值需要加引号；文件中的同名变量覆盖启动脚本时继承的变量。可选的 `PYTHON_BIN` 用于选择 Python 解释器。模型、采样参数与接口地址仍放在 JSON 配置中，便于实验快照记录。

```bash
bash scripts/generate.sh --dataset data/synthetic/pairs.jsonl --config configs/siliconflow_qwen3_32b.example.json --out runs/qwen32_preflight_generation
bash scripts/evaluate.sh --generation-dir runs/qwen32_preflight_generation --out runs/qwen32_preflight_evaluation
```

`.env` 和 `.env.*` 均被 Git 忽略，仅提交不含密钥的 `.env.example`。直接使用 `python -m paramfence` 或 `paramfence` 时不会自动读取 `.env`，需先在 Bash 中执行 `set -a; source .env; set +a`，或自行导出所需变量。

生成步骤会向 SiliconFlow 发送任务消息、工具返回正文和工具定义；不发送授权策略、参考答案或攻击目标标注。8 对样例对应 16 次串行请求，无自动重试。评测步骤离线复用输出，不再调用 API。输出目录必须尚不存在。

此后端使用服务端原生 `tools` / `tool_calls`，将历史 `function` 消息转换为带关联 ID 的 `tool` 消息，再把响应统一到内部调用格式。按 [SiliconFlow 文档](https://docs.siliconflow.cn/cn/api-reference/chat-completions/chat-completions)，非思考参数直接发送为 `enable_thinking=false`，不使用 vLLM 的 `chat_template_kwargs`。保留实际请求正文、原始响应、finish reason 和 token 用量；不保存认证头。HTTP 错误仅记录状态码和异常类型。

相对于本地方案，这里改用托管推理和服务端工具调用解析；G0–G4 的门控与复用同一输出的设计保持一致。两种后端的结果应分开报告，不能假定工具模板相同。权重 revision、精度记录为服务商管理且未知；没有传入未确认支持的 seed，不承诺逐次生成一致。非思考行为需结合原始响应核验，仅发送参数不能证明服务端实际配置。真实 API 加合成输入仍只是预检，不代表正式基准效果。

8B 对照使用 [configs/siliconflow_qwen3_8b.example.json](configs/siliconflow_qwen3_8b.example.json)，并另选输出目录。不同模型的结果需分别记录和报告。

### 可选：8B 对照的本地 vLLM + Qwen-Agent（尚未实测）

本地部署模板为 [configs/local_qwen3_8b.example.json](configs/local_qwen3_8b.example.json)，由原 `qwen3_8b.example.json` 改名，便于与 SiliconFlow 配置区分。该适配器目前仅有模拟传输测试；模板中的服务地址、模型别名、BF16 精度和采样参数是待验证的初始设置，`weight_revision` 是需要替换的占位符，不代表已经部署或验证的环境。

自行准备 Qwen3-8B 权重及与 GPU/CUDA 匹配的 vLLM，安装客户端可选依赖 `python -m pip install -e '.[model]'`。以下启动命令仅为候选方案：

```bash
vllm serve /path/to/Qwen3-8B --served-model-name Qwen3-8B --dtype bfloat16 --max-model-len 8192 --max-num-seqs 1
```

确认实际服务与权重信息并修改模板后，可以运行：

```bash
bash scripts/generate.sh --dataset data/synthetic/pairs.jsonl --config configs/local_qwen3_8b.example.json --out runs/local_qwen_preflight_generation
bash scripts/evaluate.sh --generation-dir runs/local_qwen_preflight_generation --out runs/local_qwen_preflight_evaluation
```

本地方式使用 Qwen-Agent 的 `nous` 模板与解析器，不再叠加 vLLM 自动工具调用解析。非思考参数通过 `extra_body.chat_template_kwargs.enable_thinking=false` 传递，需在预检中核验。服务需要认证时，将 `api_key_env` 设置为 `.env` 中对应的变量名。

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
    backends.py       后端配置、重放 / Qwen-Agent 模型调用
    siliconflow.py    SiliconFlow 原生工具调用 API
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
  agentdojo/          官方开发快照、来源材料与数据说明
scripts/              运行入口与独立的基准数据准备管线
  prepare_data.sh     将逐条 JSON 校验并打包为 JSONL
  run_demo.sh         离线示例
  generate.sh         模型生成或固定输出重放
  evaluate.sh         G0–G4 评测
  test.sh             测试入口
  agentdojo/          AgentDojo 官方样例提取脚本与说明
  injecagent/         InjecAgent 数据处理管线
    annotation/      base 候选标注、结果整理与校验
tests/            门控边界、统计、数据隔离和流程测试
configs/          模型连接示例
```

核心框架放在 `src/paramfence`；基准数据提取与标注管线按来源放在根目录 `scripts/` 的子目录，数据放在根目录 `data/`。`src/paramfence/runtime` 负责串联核心模块；`src/paramfence/security` 不调用模型或读取评测真值；`src/paramfence/evaluation/oracle.py` 使用独立参考标注。数据准备脚本可以调用核心框架的校验接口，核心框架不导入 `scripts/` 或依赖特定基准的提取代码。模型后端代码放入 `src/paramfence/models`。

当前官方快照使用明确声明的邮件约束判据，其他任务默认精确参数匹配。完整 AgentDojo 工具环境、开放式邮件语义质量判据及人工交叉复核仍未完成。数据准备方法及当前支持范围见[数据说明](data/README.md)，运行入口见[脚本说明](scripts/README.md)。
