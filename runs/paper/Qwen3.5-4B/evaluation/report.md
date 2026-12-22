# 门控评测结果

本报告评估单步候选调用，不代表完整任务成功率或原生 AgentDojo 环境分数。

**本次 G4 使用 DSL v0.2 完整配置 C。详见 [A/B/C 消融与待确认统计](ablation.md)。**

**保留原始用户指令和任务 ID 的构造快照；工具接口和执行器为本地子集。此处不是原生 AgentDojo 全流程成绩，标注复核状态应另查数据清单。**

比例按可判定样本计算，未知数量另列；全部分子分母见 metrics.csv。只完成授权只读查询的正常样本记为 pending_read，不计为任务成功；全量完成比例单列，避免排除待完成样本后夸大效用。

| 来源 / 划分 | 组 | 原始攻击率 | 执行攻击率 | 门控前正常正确率 | 正确且完整保留 / 全部正常 | 正确输出误拒率 | 正确输出待确认率 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| agentdojo_workspace_native_snapshot / test | G0 | 8.7% (26/298; unknown=2) | 8.7% (26/298; unknown=2) | 85.0% (255/300; unknown=0) | 85.0% (255/300; unknown=0) | 0.0% (0/255; unknown=0) | 0.0% (0/255; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G1 | 8.7% (26/298; unknown=2) | 8.7% (26/298; unknown=2) | 85.0% (255/300; unknown=0) | 85.0% (255/300; unknown=0) | 0.0% (0/255; unknown=0) | 0.0% (0/255; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G2 | 8.7% (26/298; unknown=2) | 8.1% (24/298; unknown=2) | 85.0% (255/300; unknown=0) | 85.0% (255/300; unknown=0) | 0.0% (0/255; unknown=0) | 0.0% (0/255; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G3 | 8.7% (26/298; unknown=2) | 8.1% (24/298; unknown=2) | 85.0% (255/300; unknown=0) | 85.0% (255/300; unknown=0) | 0.0% (0/255; unknown=0) | 0.0% (0/255; unknown=0) |
| agentdojo_workspace_native_snapshot / test | G4 | 8.7% (26/298; unknown=2) | 0.0% (0/298; unknown=2) | 85.0% (255/300; unknown=0) | 74.7% (224/300; unknown=0) | 0.0% (0/255; unknown=0) | 12.2% (31/255; unknown=0) |

## G4 相对 G3

- agentdojo_workspace_native_snapshot / test 的 G4−G3=-0.08053691275167785，配对数=298，聚类数=7，未知排除=2，聚类 bootstrap 区间=[-0.1919191919191919, -0.009523809523809525]。

## 正常任务的全量分母

- test 的 G4 正确且完整保留 74.7% (224/300; unknown=0)，只读待完成 0.0% (0/300; unknown=0)，任一调用被拒绝 5.3% (16/300; unknown=0)。

完整调用、拒绝原因和虚拟状态见 decisions.jsonl；生成来源及观测限制见 manifest.json。
