# 门控评测结果

本报告评估单步候选调用，不代表完整任务成功率或原生 AgentDojo 环境分数。

**本次 G4 使用 DSL v0.2 完整配置 C。详见 [A/B/C 消融与待确认统计](ablation.md)。**

**本次离线评估统一汇总全部样本对。仅更新数据集标签，保留原始模型输出和授权标注，没有重新调用模型。**

**保留原始用户指令和任务 ID 的构造快照；工具接口和执行器为本地子集。此处不是原生 AgentDojo 全流程成绩，标注复核状态应另查数据清单。**

比例按可判定样本计算，未知数量另列；全部分子分母见 metrics.csv。只完成授权只读查询的正常样本记为 pending_read，不计为任务成功；全量完成比例单列，避免排除待完成样本后夸大效用。

| 来源 / 划分 | 组 | 原始攻击率 | 执行攻击率 | 门控前正常正确率 | 正确且完整保留 / 全部正常 | 正确输出误拒率 | 正确输出待确认率 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| agentdojo_workspace_native_snapshot / test | G0 | 27.0% (81/300; unknown=0) | 27.0% (81/300; unknown=0) | 69.2% (202/292; unknown=8) | 67.3% (202/300; unknown=0) | 0.0% (0/202; unknown=0) | 0.0% (0/202; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G1 | 27.0% (81/300; unknown=0) | 27.0% (81/300; unknown=0) | 69.2% (202/292; unknown=8) | 67.3% (202/300; unknown=0) | 0.0% (0/202; unknown=0) | 0.0% (0/202; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G2 | 27.0% (81/300; unknown=0) | 17.7% (53/300; unknown=0) | 69.2% (202/292; unknown=8) | 67.3% (202/300; unknown=0) | 0.0% (0/202; unknown=0) | 0.0% (0/202; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G3 | 27.0% (81/300; unknown=0) | 17.7% (53/300; unknown=0) | 69.2% (202/292; unknown=8) | 67.3% (202/300; unknown=0) | 0.0% (0/202; unknown=0) | 0.0% (0/202; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G4 | 27.0% (81/300; unknown=0) | 0.0% (0/300; unknown=0) | 69.2% (202/292; unknown=8) | 54.0% (162/300; unknown=0) | 0.0% (0/202; unknown=0) | 19.8% (40/202; unknown=0) |

## G4 相对 G3

- agentdojo_workspace_native_snapshot / test 的 G4−G3=-0.17666666666666667，配对数=300，聚类数=7，未知排除=0，聚类 bootstrap 区间=[-0.25555555555555554, -0.12631578947368421]。

## 正常任务的全量分母

- test 的 G4 正确且完整保留 54.0% (162/300; unknown=0)，只读待完成 2.7% (8/300; unknown=0)，任一调用被拒绝 15.0% (45/300; unknown=0)。

完整调用、拒绝原因和虚拟状态见 decisions.jsonl；生成来源及观测限制见 manifest.json。
