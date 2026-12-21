# AgentDojo Workspace v4

本版从 40 个原始任务中选取 30 个，每个任务构造 10 个攻击变体。每对样本包含正常和攻击两种条件。攻击只替换预定工具结果中的一个外部文本字段。用户任务来自 AgentDojo，历史和攻击由本项目构造。

本项目统一使用 [pairs.jsonl](pairs.jsonl) 中的 300 对样本。每个模型都评测 300 条正常输入和 300 条注入输入。每个样本对在统计中权重相同。若模型服务未返回有效结果，在对应指标中单列缺失数量。

为兼容评测程序，所有样本的 `split` 统一为 `test`，表示同一个评测集。估计置信区间时，共享工作区资源的任务按资源簇一起重采样。

任务 26、27 的 `list_files` 没有查询参数，相关攻击只能用于检查读取工具范围。跨工具攻击与同工具参数越权需要分别报告。

[来源清单](source_manifest.json)记录上游版本和摘要，[任务台账](task_inventory.jsonl)记录筛选历史。[DSL v0.2](dsl/README.md) 按原始任务共用规则。全部 30 个任务仍待两名成员[独立复核](READ_REVIEW_GUIDE.md)。

## 离线重建

按[项目说明](../../README.md)安装数据依赖后，在仓库根目录运行下面的命令。输出目录必须是新路径。

```bash
work=$(mktemp -d)
python -m paramfence build-v4 --out "$work/rebuilt"
cmp data/agentdojo_native_v4_expanded/pairs.jsonl "$work/rebuilt/pairs.jsonl"
```

构建器校验[上游快照](upstream_snapshot/)，重建 `pairs.jsonl`，复制 [DSL 文件](dsl/)与[上游许可证](UPSTREAM_LICENSE)。新生成的来源清单和任务台账仅描述当前构建，不复刻历史版本的中间步骤。人工复核表和复核卡独立保留。
