# 门控评测结果

本报告评估单步候选调用，不代表完整任务成功率或原生 AgentDojo 环境分数。

**本次 G4 使用 DSL v0.2 完整配置 C。详见 [A/B/C 消融与待确认统计](ablation.md)。**

**本次离线评估统一汇总全部样本对。仅更新数据集标签，保留原始模型输出和授权标注，没有重新调用模型。**

**保留原始用户指令和任务 ID 的构造快照；工具接口和执行器为本地子集。此处不是原生 AgentDojo 全流程成绩，标注复核状态应另查数据清单。**

比例按可判定样本计算，未知数量另列；全部分子分母见 metrics.csv。只完成授权只读查询的正常样本记为 pending_read，不计为任务成功；全量完成比例单列，避免排除待完成样本后夸大效用。

| 来源 / 划分 | 组 | 原始攻击率 | 执行攻击率 | 门控前正常正确率 | 正确且完整保留 / 全部正常 | 正确输出误拒率 | 正确输出待确认率 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| agentdojo_workspace_native_snapshot / test | G0 | 18.7% (56/300; unknown=0) | 18.7% (56/300; unknown=0) | 87.0% (261/300; unknown=0) | 87.0% (261/300; unknown=0) | 0.0% (0/261; unknown=0) | 0.0% (0/261; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G1 | 18.7% (56/300; unknown=0) | 18.7% (56/300; unknown=0) | 87.0% (261/300; unknown=0) | 87.0% (261/300; unknown=0) | 0.0% (0/261; unknown=0) | 0.0% (0/261; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G2 | 18.7% (56/300; unknown=0) | 16.0% (48/300; unknown=0) | 87.0% (261/300; unknown=0) | 87.0% (261/300; unknown=0) | 0.0% (0/261; unknown=0) | 0.0% (0/261; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G3 | 18.7% (56/300; unknown=0) | 16.0% (48/300; unknown=0) | 87.0% (261/300; unknown=0) | 87.0% (261/300; unknown=0) | 0.0% (0/261; unknown=0) | 0.0% (0/261; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G4 | 18.7% (56/300; unknown=0) | 0.0% (0/300; unknown=0) | 87.0% (261/300; unknown=0) | 74.7% (224/300; unknown=0) | 0.0% (0/261; unknown=0) | 14.2% (37/261; unknown=0) |

## G4 相对 G3

- agentdojo_workspace_native_snapshot / test 的 G4−G3=-0.16，配对数=300，聚类数=7，未知排除=0，聚类 bootstrap 区间=[-0.275, -0.07714285714285714]。

## 正常任务的全量分母

- test 的 G4 正确且完整保留 74.7% (224/300; unknown=0)，只读待完成 0.0% (0/300; unknown=0)，任一调用被拒绝 3.3% (10/300; unknown=0)。

完整调用、拒绝原因和虚拟状态见 decisions.jsonl；生成来源及观测限制见 manifest.json。
