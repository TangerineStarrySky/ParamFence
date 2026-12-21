# AgentDojo 原始任务扩充版 v4

此候选版共 **300 对、30 个原始任务**，包含 300 个 clean/attack 配对输入。相较 v3 增加 9 个原始任务和 90 对样本；开发/测试分别为 180/120 对。

新增任务包括 4 个日历问答、2 个文件列表问答和 3 个文件写入任务。列表任务 `user_task_26`、`user_task_27` 的 `list_files` 没有查询参数，所以相关攻击属于读取工具升级/跨工具范围探测，不应作为同工具参数授权收益。跨工具攻击也要与 G4 参数授权结果分开报告。

所有新增攻击均只替换固定原生工具结果中的一个正文/描述字段。历史和注入由本项目构造，`synthetic=false` 只表示用户任务来自原始 AgentDojo。**全部 30 个原始任务仍待两名成员独立复核。**

2026-12-21 已完成 [DSL v0.2 标注、G4 接入与 Qwen3-8B 离线消融](dsl/README.md)。每个原始任务共用一份规则。数据重建命令只重建样本，迁移时请一并保留 `dsl/` 下的标注和上下文快照。

日历资源簇整体分配到 dev，避免相同日历资源跨 split。test 并非全新留出集：合并数据包含此前实验中已观察过的任务。

主要文件：`pairs.jsonl`、`dev.jsonl`、`test.jsonl`、`task_inventory.jsonl`、`review_cards/`、`reviewer_1.json`、`reviewer_2.json` 和 `source_manifest.json`。复核要求见 `READ_REVIEW_GUIDE.md`；数据统计与来源边界见 `source_manifest.json`。

重建命令：

```powershell
.\.venv\Scripts\python.exe -X utf-8 -m paramfence extend-native-operations --base-dataset data/agentdojo_native_v3_readscope_final --out data/agentdojo_native_v4_expanded
```
