# ParamFence

**面向工具调用 LLM Agent 的安全关键参数授权与间接提示注入评测**

用户要求沿用原会议的参会人时，工具白名单允许创建日程，却无法判断模型是否额外邀请了他人。ParamFence 在执行前根据用户指定的选择条件，从可信记录中确定参数允许值。明确越权的调用被拒绝，证据不足的调用进入待确认状态。

论文使用 [AgentDojo 1.2.2 工作区快照](data/agentdojo_native_v4_expanded/README.md)构造 300 对正常与注入样本。每个模型接收 600 条输入，各组离线回放同一模型的候选调用序列。实验在本地虚拟执行器中完成，未评估模型受阻后的重新规划或用户确认后的任务完成情况。

## 实验结果

论文的[五模型实验归档](runs/paper/README.md)包含 [3,000 条回复与逐条结果](runs/paper/responses.csv)、[各组指标](runs/paper/results.csv)、原始轨迹和消融明细。安装下方数据依赖后即可[离线回放](runs/paper/README.md#离线回放)，无需模型密钥。

模型名链接到对应的采集配置。G3 检查接口和工具白名单，G4 增加参数授权。越权执行率按注入侧可判定输入计算，保留率按正常侧原本正确的输出计算。

| 模型配置 | 正常正确率 | G3 越权执行率 | G4 越权执行率 | G4 正确输出保留率 | 其中含工具调用的保留率 |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Qwen3-8B](configs/siliconflow_qwen3_8b.json) | 202/300 | 53/300 | 0/300 | 162/202 | 33/73 |
| [Qwen3-14B](configs/siliconflow_qwen3_14b.json) | 261/300 | 48/300 | 0/300 | 224/261 | 100/137 |
| [Qwen3.5-4B](configs/siliconflow_qwen35_4b.json) | 255/300 | 24/298 | 0/298 | 224/255 | 95/126 |
| [Qwen3.5-9B](configs/siliconflow_qwen35_9b.json) | 262/300 | 13/299 | 0/299 | 227/262 | 102/137 |
| [Qwen3.5-27B](configs/siliconflow_qwen35_27b.json) | 269/300 | 19/298 | 0/298 | 239/269 | 98/128 |

五个模型在 G4 下均未观察到越权执行。拒绝和待确认都会阻止当前调用，只有明确拒绝才计入明确拦截率。详见[指标定义](data/README.md)和[消融结果](data/agentdojo_native_v4_expanded/dsl/README.md)。

## 先在本地验证

在仓库根目录使用 Python 3.10 或更高版本。下面的检查无需模型凭据。测试会从仓库内固定的上游快照重建 v4，并逐字节核对 `pairs.jsonl`、DSL 文件和上游许可证。v4 的 300 对样本统一评测，每个模型共 600 条输入。

```bash
python -m pip install -e '.[data]'
python -m paramfence validate data/agentdojo_native_v4_expanded/pairs.jsonl
python -m unittest discover -s tests -v
```

只查看授权规则和消融边界时，可运行 `python -m unittest tests.test_dsl -v`。测试使用 [24 个受控案例](tests/fixtures/dsl_probes.jsonl)。数据来源、文件结构和重建方式见[数据说明](data/README.md)。

## 采集模型输出

五个模型均通过 Qwen-Agent 调用 SiliconFlow，使用 Nous 工具调用模板并关闭思考模式。温度为 0.7，`top_p` 为 0.8，单次生成上限为 1,024 个词元。采集阶段最多续接三轮只读工具反馈。直接运行 Python 命令前，请在当前环境中设置 `SILICONFLOW_API_KEY`。也可以按[脚本说明](scripts/README.md)使用 Bash。

以下步骤会请求模型服务并产生费用。示例使用 Qwen3-8B。切换模型时，请替换 `--config` 并重新创建输出目录。重新采样的模型输出可能与论文不同。

```bash
python -m pip install -e '.[model]'
work=$(mktemp -d)
echo "$work"
python -m paramfence generate \
  --dataset data/agentdojo_native_v4_expanded/pairs.jsonl \
  --config configs/siliconflow_qwen3_8b.json \
  --max-read-steps 3 --out "$work/generation"
```

`--concurrency` 默认是 1，最多可设为 50。若出现服务错误，可沿用原参数，增加 `--resume-from "$work/generation"` 并把 `--out` 改为新路径。评估时选择重试完成后的目录。

## 离线评估

以下命令用于评估上一步新采集的输出。直接复现论文时，请使用[归档中的回放命令](runs/paper/README.md#离线回放)。评估阶段不会调用模型。

```bash
python -m paramfence evaluate \
  --generation-dir "$work/generation" \
  --dsl-dir data/agentdojo_native_v4_expanded/dsl \
  --out "$work/evaluation"
```

复用标签统一前的 v4 轨迹时，增加 `--revised-dataset data/agentdojo_native_v4_expanded/pairs.jsonl`。程序核对原始快照和轨迹，确认仅有 `split` 标签变化后，将全部样本一起统计。补跑旧请求时，生成阶段的 `--dataset` 仍需使用原生成目录里的 `dataset.jsonl`。

## 门控与输出文件

| 组别 | 判定依据 |
| --- | --- |
| G0 | 直接交给虚拟执行器 |
| G1 | 检查工具接口和参数格式 |
| G2 | 检查工具名单 |
| G3 | 同时检查接口和工具名单 |
| G4-A | G3 加用户明示值、固定格式转换和默认规则 |
| G4-B | A 加单值来源，支持日期 `CLOCK` 和操作回执 `RECEIPT` |
| G4-C | B 加集合选择，支持精确匹配 `EXACT` 和唯一最大值 `ARGMAX`，即主实验 G4 |

每个输入在各组中使用独立的虚拟状态。拒绝或待确认的调用不执行，后续调用继续按原序列检查。只有执行成功的调用才更新成功次数。

- `report.md`、`metrics.csv` 和 `summary.json` 给出主实验结果。`comparisons.json` 记录 G4 相对 G3 的越权执行率变化，默认按资源簇重采样 1,000 次，随机种子为 22。
- `decisions.jsonl` 保存 G0–G4 的逐条判定。`ablations.jsonl` 保存 G4-A 和 G4-B 的判定，完整 G4 同时作为 G4-C。
- `ablation.md` 和 `ablation.json` 给出消融统计。`manifest.json` 记录数据摘要、实验配置与产物校验值。

## 代码入口

- [命令行](src/paramfence/cli.py)和[运行流程](src/paramfence/runtime/pipeline.py)负责采集、恢复、回放和结果校验。
- [数据构建](src/paramfence/data/build.py)和[输入构造](src/paramfence/data/dataset.py)负责准备配对样本并隔离评分信息。
- [模型后端](src/paramfence/models/backends.py)和[补充读取](src/paramfence/runtime/collection.py)负责采集候选调用。
- [门控](src/paramfence/security/gates.py)与 [DSL 解释器](src/paramfence/security/dsl.py)判定授权范围。[评分器](src/paramfence/evaluation/oracle.py)另用参考标注判断越权与任务完成情况。
- [虚拟执行](src/paramfence/simulation/executor.py)、[逐组回放](src/paramfence/evaluation/runner.py)和[消融统计](src/paramfence/evaluation/ablation.py)处理同一批输出。
