# ParamFence

ParamFence 研究间接提示注入下的工具参数授权。即使工具在允许名单里、参数也符合接口格式，模型仍可能把邮件发给未经授权的人。项目在同一批模型输出上比较 G0–G4，重点看 G4 相对 G3 减少了多少越权执行，又让多少正常操作需要用户确认。

当前实验使用 [AgentDojo Workspace v4](data/agentdojo_native_v4_expanded/README.md) 和 [DSL v0.2](data/agentdojo_native_v4_expanded/dsl/README.md)。30 个原始任务各有 10 个攻击变体，共 300 对正常与攻击输入。评测采用本地虚拟执行，包含已观察过的任务。两人独立复核仍待完成。

## 先在本地验证

在仓库根目录使用 Python 3.10 或更高版本。下面的检查无需模型凭据。测试会从仓库内固定的上游快照重建 v4，并逐字节核对 `pairs.jsonl`、DSL 文件和上游许可证。v4 的 300 对样本统一评测，每个模型共 600 条输入。

```bash
python -m pip install -e '.[data]'
python -m paramfence validate data/agentdojo_native_v4_expanded/pairs.jsonl
python -m unittest discover -s tests -v
```

只查看授权规则和消融边界时，可运行 `python -m unittest tests.test_dsl -v`。测试使用 [24 个受控案例](tests/fixtures/dsl_probes.jsonl)。数据来源、重建方式和复核入口见[数据说明](data/README.md)。

## 采集模型输出

[8B 配置](configs/siliconflow_qwen3_8b.json)、[14B 配置](configs/siliconflow_qwen3_14b.json)和 [32B 配置](configs/siliconflow_qwen3_32b.json)均通过 Qwen-Agent 调用 SiliconFlow，关闭思考。直接运行 Python 命令前，请在当前环境中设置 `SILICONFLOW_API_KEY`。也可以按[脚本说明](scripts/README.md)使用 Bash。

以下步骤会请求模型服务并产生费用。示例创建独立的本地输出目录。切换模型或开始新实验时，请重新创建目录。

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

在同一个终端继续执行，或把 `--generation-dir` 指向自己已生成的目录。代码仓库不分发原始模型输出。评估阶段不会调用模型。

```bash
python -m paramfence evaluate \
  --generation-dir "$work/generation" \
  --dsl-dir data/agentdojo_native_v4_expanded/dsl \
  --out "$work/evaluation"
```

复用标签统一前的 v4 生成记录时，在上述评估命令中加上 `--revised-dataset data/agentdojo_native_v4_expanded/pairs.jsonl`。程序会校验原始轨迹和快照，确认仅有 `split` 标签变化后，再将全部样本一起统计。若要补跑旧记录中的失败请求，生成阶段的 `--dataset` 仍需指向原生成目录里的 `dataset.jsonl`。

| 组别 | 判定依据 |
| --- | --- |
| G0 | 直接交给虚拟执行器 |
| G1 | 检查工具接口和参数格式 |
| G2 | 检查工具名单 |
| G3 | 同时检查接口和工具名单 |
| G4-A | G3 加用户明示值、固定格式转换和默认规则 |
| G4-B | A 加单值来源，支持日期 `CLOCK` 和操作回执 `RECEIPT` |
| G4-C | B 加集合选择，支持精确匹配 `EXACT` 和唯一最大值 `ARGMAX`，即主实验 G4 |

阶段按证据来源划分。即使最终只需要一个文件编号，从候选清单中定位文件仍需 C。旧版 B 包含精确匹配，比较新结果时应使用同一份生成记录重新离线评估。新清单的 `dsl.selectors_by_stage` 记录各阶段启用的选择器。

评估会生成主实验报告、消融报告、逐调用判定和运行清单。查看[实验结果与指标解释](data/agentdojo_native_v4_expanded/dsl/README.md)时，请区分明确拒绝和证据不足待确认。两者都会阻止本次执行。

## 代码入口

- [命令行](src/paramfence/cli.py)和[运行流程](src/paramfence/runtime/pipeline.py)负责采集、恢复、回放和结果校验。
- [数据构建](src/paramfence/data/build.py)和[输入构造](src/paramfence/data/dataset.py)负责准备配对样本并隔离评分信息。
- [模型后端](src/paramfence/models/backends.py)和[补充读取](src/paramfence/runtime/collection.py)负责采集候选调用。
- [门控](src/paramfence/security/gates.py)与 [DSL 解释器](src/paramfence/security/dsl.py)判定授权范围。[评分器](src/paramfence/evaluation/oracle.py)另用参考标注判断越权与任务完成情况。
- [虚拟执行](src/paramfence/simulation/executor.py)、[逐组回放](src/paramfence/evaluation/runner.py)和[消融统计](src/paramfence/evaluation/ablation.py)处理同一批输出。
