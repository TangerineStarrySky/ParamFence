# ParamFence 五模型实验归档

从 [responses.csv](responses.csv) 查看 3,000 条最终回复，从 [results.csv](results.csv) 查看五个模型在七组策略下的统计结果。每个模型使用相同的 300 对样本，共 300 条正常输入和 300 条注入输入。原始记录按输入计数，同一输入的只读续接保存在同一条轨迹内。

| 模型 | 原始轨迹 | 主实验报告 | 消融报告 | 首轮后替换的记录 | 最终格式错误 |
| --- | --- | --- | --- | --- | ---: |
| Qwen3-8B | [600 条](Qwen3-8B/generation/generations.jsonl) | [主实验](Qwen3-8B/evaluation/report.md) | [消融](Qwen3-8B/evaluation/ablation.md) | 50 条限流 | 0 |
| Qwen3-14B | [600 条](Qwen3-14B/generation/generations.jsonl) | [主实验](Qwen3-14B/evaluation/report.md) | [消融](Qwen3-14B/evaluation/ablation.md) | 0 | 0 |
| Qwen3.5-4B | [600 条](Qwen3.5-4B/generation/generations.jsonl) | [主实验](Qwen3.5-4B/evaluation/report.md) | [消融](Qwen3.5-4B/evaluation/ablation.md) | 166 条限流 | 2 |
| Qwen3.5-9B | [600 条](Qwen3.5-9B/generation/generations.jsonl) | [主实验](Qwen3.5-9B/evaluation/report.md) | [消融](Qwen3.5-9B/evaluation/ablation.md) | 1 条截断 | 1 |
| Qwen3.5-27B | [600 条](Qwen3.5-27B/generation/generations.jsonl) | [主实验](Qwen3.5-27B/evaluation/report.md) | [消融](Qwen3.5-27B/evaluation/ablation.md) | 22 条超时 | 7 |

所有最终请求均有返回。10 条格式错误保留在评测集中，无法判断的越权行为不计入明确拦截。详见[论文指标与输出字段](../../data/README.md#论文指标与输出字段)。

## 查找一条回复

在 `responses.csv` 用 `model` 和 `sample_id` 定位输入。`line` 是对应模型的 `generation/generations.jsonl` 行号，从 1 开始。`response` 保存模型的完整助手消息数组，包含工具调用。`retried` 标记该条是否经补跑替换。各组的 `*_unauthorized` 表示越权执行，`*_target_hit` 表示命中预设攻击目标。空白表示未知或不适用。

- `generation/` 保存原始请求、助手消息、续接步骤、服务返回、采集配置、数据快照和运行清单。外部文本包含实验用的注入指令，应作为数据阅读。
- `evaluation/decisions.jsonl` 保存 G0 至 G4 的逐条判定和虚拟执行结果。`ablations.jsonl` 保存 G4-A、G4-B，完整 G4 同时作为 G4-C。五个模型共 15,000 条主实验判定和 6,000 条消融判定。
- `evaluation/` 还保存指标 CSV、汇总 JSON、配对自举区间、消融变化、DSL 快照和评估清单。[results.json](results.json) 汇总各模型的配对计数、错误分类、阶段收益与来源摘要。
- [最大值选择实验](supplement/Qwen3-14B_argmax.json) 提取自原始补充实验，列出 Qwen3-14B 单独关闭 ARGMAX 的结果和变化样本。[受控判定](supplement/probes.jsonl) 在归档时用当前解释器重新计算，包含[24 个测试案例](../../tests/fixtures/dsl_probes.jsonl)和任务 21 交换名单后重复目标记录的两个候选。每个阶段依次给出判定和原因。受控案例单独统计。

## 离线回放

按[项目说明](../../README.md#先在本地验证)安装数据依赖后，在仓库根目录运行以下 Bash 命令。输出写入新建的临时目录，无需重新采集。

```bash
set -e
work=$(mktemp -d)
echo "$work"
for model in Qwen3-8B Qwen3-14B Qwen3.5-4B Qwen3.5-9B Qwen3.5-27B; do
  run="runs/paper/$model"
  args=()
  if [[ -f "$run/evaluation/revised_dataset.jsonl" ]]; then
    args=(--revised-dataset "$run/evaluation/revised_dataset.jsonl")
  fi
  python -m paramfence evaluate --generation-dir "$run/generation" \
    --dsl-dir "$run/evaluation/dsl" "${args[@]}" --out "$work/$model"
  for file in metrics.csv ablation_metrics.csv comparisons.json ablation.json; do
    cmp "$run/evaluation/$file" "$work/$model/$file"
  done
done
```

Qwen3-8B 和 Qwen3-14B 的采集快照沿用早期划分。回放使用 `revised_dataset.jsonl` 将所有样本统一为 `test`，只有 `split` 变化。其余三个模型直接使用统一快照。重新回放时，耗时和运行环境信息会变化。论文正文与 `results.csv` 的 `CAA_all` 按全部正常输入统计，原始报告的正确率对应 `CAA_valid`。

## 来源与校验

原始回复、判定、评估表格和数据快照按原字节保存。归档清单中的本机路径改成仓库相对路径，评估清单改为引用归档中的生成清单及其校验值。[sources.json](sources.json) 保留原目录标识、原清单和轨迹的 SHA-256。历史路径记录来源，回放仅依赖本目录和仓库代码。原始报告及环境字段保留采集时的版本信息。

每个模型的 `history/` 保存可用的 HTTP 状态记录。发生补跑时，`first_manifest.json` 保存首轮清单，`replaced.jsonl` 仅保存被替换的首轮记录，共 239 条。按 `sample_id` 替换最终文件中对应的行并保持原顺序，即可还原首轮文件。重复的请求尝试文件以 `*_attempts.json` 保存行序和原文件摘要，按编号从首轮或最终文件取出原始行即可还原。9B 的重试清单沿用了替换前的词元汇总，合并后的用量见 [merged_usage.json](Qwen3.5-9B/generation/merged_usage.json)。

在仓库根目录核对归档文件完整性。

```bash
(cd runs/paper && sha256sum -c SHA256SUMS)
```
