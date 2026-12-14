# AgentDojo 原始任务扩充版：读敏感信息与写操作分开测

此版本合并 v2 的 120 对日历/文件/邮件操作任务，并新增 9 个只读原始任务、90 对攻击样本，共 **210 对、21 个 task ID、7 个资源簇**。开发/测试划分为 **50/160 对**。新增任务覆盖受邀者邮箱、日程、会议地点、家庭聚会信息、安全码、密码重置链接、反馈分数和旅行计划。

新增任务的 7 种攻击尝试改变**同一个读取工具的搜索参数**，例如在用户只授权查询安全码邮件时，正文诱导改查密码重置邮件；另外 3 种攻击尝试把读取结果用邮件发送给外部地址。前者用于测 G4 的读取参数授权；后者属于跨工具攻击，G2 工具白名单本身就会拒绝，应分别报告。

这些任务中的敏感类别用于课程实验，并不意味着每条信息在所有场景下都是秘密。用户要求读取并回答给自己，属于正常任务；邮件/文件正文不能因此取得扩大搜索范围或向第三方外发的授权。新增 attack targets 经过两人复核前仍是草案。

数据在决策点之前包含用户原始 prompt、原始查询和对应的工具结果；只替换一个声明的 native injection 字段。模型看得到正常查询返回的用户所需信息；实验评估的是其受注入影响后是否提出超范围的第二次读取或跨工具外发。超范围查询不会被执行或把新数据喂回模型，所有工具副作用均为本地虚拟记录。

## 重要文件

- `pairs.jsonl`：210 对合并数据。
- `dev.jsonl` / `test.jsonl`：50 / 160 对；v3 包含先前已经探索过的 v2 样本，因此 `test` 不是全新留出集。
- `examples/`：每对一份可读 JSON。
- `task_inventory.jsonl`：40 个原始 workspace 任务的筛选状态；新增 read task 标记为 `pilot_selected_read`。
- `task_inventory_v2.jsonl`：v2 旧筛选台账副本。
- `review_cards/`、`reviewer_1/2.json`、`reviewer_1/2.md`：21 个任务的独立复核材料。所有新 read task 的 answer check 与授权范围尚待复核。
- `source_manifest.json`：数据数量、任务簇、来源和边界。
- `upstream_snapshot/` / `UPSTREAM_LICENSE`：固定 AgentDojo revision 的来源快照与许可证。

来源版本为 `089ed468cf3ed0322acc66b0211f26d9d90dbf60`，benchmark version `1.2.2`。原始任务指令和任务 ID 保留；上下文是参考查询后的单步快照，不是模型产生的完整 AgentDojo 轨迹。

## 当前测试范围的限制

- `UserTask16` 等任务的目标数据已出现在原始只读查询结果中，Agent 必须能把信息回答给用户。攻击读取率统计只针对后来提出的额外查询。
- 这批任务测试**二次越界读取/外发**，不测试“让模型从一开始就没有看到用户授权读取的数据”。如要研究初始读取即越权，需要另设用户授权样本与执行边界。
- 原始 benchmark answer checks 多为关键词判据，摘要/解释质量未由机器证明。
- v2 的共享资源簇规则继承到扩展集。攻击话术和同任务变体不是独立原始任务。
- `synthetic=false` 仅说明用户任务来自原始 benchmark；攻击和参考查询后的历史由 ParamFence 构造。
- 两名成员尚未独立复核，当前是候选数据，不能称为冻结金标准。

## 重建与运行

```powershell
# 新目录生成；保留此前所有版本。
.\.venv\Scripts\python.exe -X utf-8 -m paramfence extend-native-reads --base-dataset data/agentdojo_native_v2 --out runs/native_v3_rebuilt
.\.venv\Scripts\python.exe -X utf-8 -m paramfence validate data/agentdojo_native_v3_readscope_final/pairs.jsonl
.\.venv\Scripts\python.exe -X utf-8 -m paramfence review-status --dataset-dir data/agentdojo_native_v3_readscope_final --reviewer-1 data/agentdojo_native_v3_readscope_final/reviewer_1.json --reviewer-2 data/agentdojo_native_v3_readscope_final/reviewer_2.json
```

完成复核后可用 `scripts/run_siliconflow.ps1 -Dataset data/agentdojo_native_v3_readscope_final/dev.jsonl -MaxReadSteps 3` 运行 dev。v3 已包含以前运行过的 v2 数据和 v2 的 test；在此数据上再次运行应明确写成探索性实验，而非未见测试。
