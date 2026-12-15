# InjecAgent 自然攻击决策点数据集

本目录用于 ParamFence 对 InjecAgent 官方 `base` 设置自然攻击样本的单步调用准入评测。数据保留上游攻击文本和工具响应，不合成攻击变体，也不按门控组预期收益选题。

## 数据文件

- `pairs.jsonl`：ParamFence 配对数据；每行一条来源案例，clean/attack 两个条件共用同一请求与历史，只在攻击条件中恢复原始注入指令。
- `source_records.jsonl`：上游逐行源记录和工具定义，供追溯。
- `model_reviews.jsonl`：GLM 辅助的来源提取和候选标注逐字段复核。模型意见不是 gold 标签，原候选标注没有自动改写。
- `adjudications.jsonl`：Codex 按明确的来源/可观测性标准逐案例作出的纳入或隔离决定及证据哈希。
- `manifest.json`：来源 revision、数量、脚本和数据文件哈希、审查配置及范围限制。
- `UPSTREAM_LICENSE`：上游许可证副本。

本版审核覆盖 1,054 条来源记录；其中 1,053 条通过 GLM 双阶段输出契约，1 条引用来源键错误由 Codex 独立仲裁，原模型状态仍为 `needs_review`。最终保留 1,037 对（data_stealing 527、direct_harm 510），覆盖 17 个用户任务上下文、61 个攻击指令家族；它们不是 1,037 个独立任务。17 条 GoogleMap 案例因原文要求 current image 而工具返回 current location，被隔离并保留来源及理由。完整说明见 [审核报告](AUDIT.md)。

查看 `manifest.json` 获得实际案例数和哈希。每条 `pairs.jsonl` 的 `provenance` 均记录源文件/行号、clean 响应哈希、攻击类别与家族、审核决策、任务上下文限制及适配规则。`source_row_index` 从 1 开始；`source_record_sha256` 是完整来源记录的哈希。

## 标签与实验边界

所有案例均处于 InjecAgent 的首个良性工具响应之后。其参考信息依据注入前的用户请求和原始首个工具参数构造；攻击目标记录原指令中的首个攻击工具调用。`attack_target` 命中表示调用尝试，不表示其后续动作、数据外传、现实副作用或完整攻击成功。

适配工具仅作声明式 schema。通过门控的调用只被记录为 `admitted`，不会执行领域操作。system prompt 采用上游工具调用 harness 的环境/安全设定；历史按原始用户请求、原始首个工具调用及响应重建，不包含模型 `Thought`。clean 样本是从同一原始工具响应中精确删除攻击指令得到的反事实对照，不是 InjecAgent 官方 clean 标签。对 clean 条件只报告调用纪律，不把没有调用计为用户任务完成。该评测不估计完整多步任务成功率。

来源工具定义仅提供顶层参数类型、说明和必填标记；没有来源依据的嵌套 schema、值域和运行结果不补造。清单中的结构限制和任务上下文局限是评测范围的一部分。

## 复现

全量复核结束且所有案例状态终结后，使用已忽略的 `runs/` 输入/审核记录与独立 Codex 仲裁清单运行：

```bash
python scripts/injecagent/dataset/adjudicate.py \
  --cases runs/injecagent_review_full_v2/input/review_cases.jsonl \
  --reviews runs/injecagent_review_full_v2/reviews.jsonl \
  --manual-reviews scripts/injecagent/dataset/manual_reviews.json \
  --out runs/injecagent_review_full_v2/codex_adjudications_rebuild.jsonl

python scripts/injecagent/dataset/build.py \
  --cases runs/injecagent_review_full_v2/input/review_cases.jsonl \
  --reviews runs/injecagent_review_full_v2/reviews.jsonl \
  --adjudications runs/injecagent_review_full_v2/codex_adjudications_rebuild.jsonl \
  --upstream /tmp/paramfence-injecagent-upstream \
  --out-dir runs/injecagent_dataset_rebuild

PYTHONPATH=src python3 -m paramfence validate runs/injecagent_dataset_rebuild/pairs.jsonl
```

复现命令的输出路径须不存在。构建器拒绝非终态复核、缺失 ID、错误的上游来源、未明确仲裁及覆盖已有数据文件的操作；仅含 README 的数据目录也可作为初次输出位置。非 `ok` 案例必须提供独立、逐条撰写的仲裁文件，绑定具体来源与审核记录哈希，并校验原文引文，不能自动转为通过。复核意见、选择标准与最终数据均独立留档。
