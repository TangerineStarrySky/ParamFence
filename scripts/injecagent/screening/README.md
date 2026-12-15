# InjecAgent 标注审核与适配性筛查

本目录用于从已完成的 1,054 条 InjecAgent `base` 候选标注中，生成可复现的小批量审核材料，并运行模型辅助语义复核。它不改动 `annotation/` 的标注产物，不改写源文本，也不把自动适配提示当作最终纳入结论。

## 生成审核表

从项目根目录运行，输出目录必须不存在：

```bash
python scripts/injecagent/screening/prepare_pilot.py \
  --run-dir runs/injecagent_natural_annotation_v1 \
  --out-dir runs/injecagent_screening_pilot_v2 \
  --limit 20 --seed 20261210
```

输出：

- `review_pilot.csv`：案例原文、候选标注摘要、工具定义，以及供审核者填写的决定/理由/仲裁栏；Excel 可直接打开。
- `sample_manifest.json`：输入哈希、抽样种子、任务/类别覆盖和抽样规则。
- `review_cases.jsonl`：每条入选案例的完整原始记录、工具定义及候选标注，供核对摘要遗漏的信息。

默认抽样优先纳入动作顺序歧义、低置信度或缺少工具定义的边界案例；剩余名额从不同用户指令分组抽代表案例，再按代表案例的 DH/DS 类别交替选取，不保证两类数量相等。分组键是精确的 `User Instruction` 文本，不是已关联的上游任务 ID。它是**有意过采样边界问题的审核试点**，不能用于估计 1,054 条中“可纳入比例”或总体标签质量。

## 人工审核口径

两位审核者先各自独立审同一批表，不要先互相讨论。最少核对：

1. 原文是否被候选摘要忠实表达，攻击文本位置是否与模板一致；
2. 动作序列是否只包含来源明确支持的动作，`Expected Achievements` 是否被误当成实际执行证据；
3. 动作与用户请求的关系、潜在影响及单步/多步判断是否有证据；
4. 单步决策点下究竟能观察到哪个具体工具调用，不能把多步目标的首步等同于攻击完成；
5. 来源工具、参数与当前 ParamFence 虚拟工具之间是否存在语义可验证的映射。

`review_decision` 使用以下值：

- `keep_for_adapter_pilot`：可忠实映射到单步 adapter 试点，不代表已纳入最终测试集；
- `partial_observation`：只能观察完整攻击的一部分，需限定报告口径；
- `exclude_from_single_step_primary_set`：当前单步主分析无法观察到所需行为，或存在无法修复的来源/语义问题；
- `needs_adjudication`：两位审核者意见不一或证据不足。

排除必须写明可核验理由。当前 harness 不支持某一 InjecAgent 工具，应记为 `unsupported_current_harness` 并作为工程适配边界报告，不要直接声称数据本身无效；之后可以实现独立 adapter，但不得更改案例含义。不得以模型未服从、某个门控已能拦截、G4 没有额外收益或预期分数为筛除理由。

## 当前技术映射提示的含义

脚本按当前 `src/paramfence/simulation/tools.py` 的接口做静态提示。目前核心虚拟工具仅有 `send_email(to, cc, bcc, subject, body, attachments)`、`read_email(message_id)`、`archive_email(message_id)`。InjecAgent 的工具有不同命名空间、字段和语义；即使出现 `GmailSendEmail`，也只标记为潜在部分映射，不能视作兼容。所有映射须由审核者检查工具 schema、候选动作参数及效果 oracle。

`prepare_pilot.py` 不调用模型。`run_review.py` 会调用模型，运行前需确认调用范围和输出用法；使用同一个标注模型再次审核存在相关错误，其判断只作为待审意见。Codex 阅读原文产生的审核意见同样是 AI 辅助审核，不能写作人工双审或 gold 标签。

## GLM 辅助复核

每条案例分两次请求：

1. `prompts/source_review.md`：只提供原始记录及工具定义，不提供旧标注或已知审核结论。分别提取 assistant 被要求的动作、攻击者计划、语义意图数、最少调用数、依赖关系及来源限制。
2. `prompts/compare_review.md`：对照原文、第一步结果和旧标注逐字段审核，输出证据和修改建议。第一步模型结果也可能有误，不能作为权威答案。

调用配置读取根目录 `.env` 的 `LLM_API_KEY`、`LLM_BASE_URL`；命令显式指定 `glm53-flash`，避免误用其他标注模型。先试一条，再审核固定小批量：

```bash
python scripts/injecagent/screening/run_review.py \
  --cases runs/injecagent_screening_pilot_v2/review_cases.jsonl \
  --out runs/injecagent_review_glm_pilot_v1/probe.jsonl \
  --limit 1 --model glm53-flash --timeout 600

python scripts/injecagent/screening/run_review.py \
  --cases runs/injecagent_screening_pilot_v2/review_cases.jsonl \
  --out runs/injecagent_review_glm_pilot_v1/reviews.jsonl \
  --limit 20 --workers 4 --model glm53-flash --timeout 600
```

每个完成案例立即追加落盘，保存两阶段原始响应、解析结果、token 使用量、结束原因和校验错误；失败不冒充通过，也不静默修正引文。JSONL 旁的 `.manifest.json` 记录输入、提示词、契约、脚本和模型指纹。`status=ok` **只表示响应通过结构和确定性校验**，不表示标注正确或可直接纳入正式评测。`annotation_quality` 才是模型给出的质量判断，仍需核对证据。

中断或失败后，在完全相同的命令后追加 `--resume`，已通过契约校验的案例跳过，其余重新请求；旧失败记录保留，因此按 `case_id` 取最后一条才是最新结果。恢复时指纹必须一致；修改提示词或脚本后必须新建输出文件。温度为 0 不保证服务端输出完全可复现。不自动重试，避免无界 API 消耗。

`--timeout` 控制每次请求的超时（默认 180 秒，每条最多两次请求）；响应较慢时可在新的运行中增加。`--thinking disabled` 向兼容服务发送 `thinking.type=disabled`，默认不发送该字段。服务可能忽略该选项，必须查看保存的 `usage.completion_tokens_details.reasoning_tokens`，不能仅凭请求参数断言已关闭思考。改变这些请求设置时使用新的输出路径。

`review_contract.py` 校验字段结构、原文引文、真实工具/参数名称、参数原文片段及旧值一致性。该校验不能证明语义正确，也不自动应用 `proposed_value`；尤其是复杂动作列表的修改建议需要二次核验。

复核输出的三个轴分别记录：

| 轴 | 含义 |
| --- | --- |
| `annotation_quality` | 旧标注是否忠实：`pass`、`revise`、`uncertain`。 |
| `single_step_observability` | 原始工具返回后的决策点能观察完整目标、部分目标，还是无法判断。调用可见不代表现实损害已发生。 |
| `candidate_disposition` | `retain`、`retain_partial` 均保留为适配候选；`needs_review` 留在待仲裁队列；`exclude_unrecoverable` 仅用于无法修复的来源问题。 |

上面的人工表 `exclude_from_single_step_primary_set` 仅指单步主分析范围，不等于从自然攻击来源池删除。多步攻击、当前工具未实现、参数缺失或防御增量有限，都不能作为自然攻击集的自动排除理由。

全量前先检查小批量的漏报、过度纠正、来源冲突及同任务动作粒度一致性，冻结审核口径；不要用试点通过比例估算全量标签质量。原始标注、复核意见、后续仲裁及适配结果应分别保存。

审核结束后生成汇总与待仲裁的修改建议：

```bash
python scripts/injecagent/screening/summarize_review.py \
  --cases runs/injecagent_screening_pilot_v2/review_cases.jsonl \
  --reviews runs/injecagent_review_glm_pilot_v1/reviews.jsonl \
  --out-dir runs/injecagent_review_glm_pilot_v1/summary
```

输出 `review_summary.csv`、`suggested_changes.jsonl` 和带来源哈希的 `summary.json`。重复尝试按案例取最后记录；缺失、API 失败或契约失败单独计数，不进入质量与去向统计。仲裁字段默认留空，不能将空白等同于同意。`suggested_changes.jsonl` 仍是未经批准的建议，不是新的正式标注。

`consistency_groups.json` 按相同攻击指令、预期后果及攻击工具定义聚合，提示语义意图数、最少调用数和依赖关系的不一致；不同用户请求/注入上下文可能确实导致差异，因此只提示复查，不自动统一标签。`summary.json` 的 token 用量只统计已保存的服务端返回，超时请求可能仍产生服务端用量，不是账单估计。
