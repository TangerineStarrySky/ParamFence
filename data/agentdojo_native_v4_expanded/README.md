# AgentDojo Workspace v4

本版从 40 个原始任务中选取 30 个，每个任务构造 10 个攻击变体。每对样本包含正常和攻击两种条件。攻击只替换预定工具结果中的一个外部文本字段。用户任务来自 AgentDojo，历史和攻击由本项目构造。

| 划分 | 配对数 | 原始任务数 |
| --- | ---: | ---: |
| [dev](dev.jsonl) | 180 | 18 |
| [test](test.jsonl) | 120 | 12 |
| [全量](pairs.jsonl) | 300 | 30 |

相同资源簇不会跨划分，日历资源簇整体分配到 dev。test 包含此前已观察过的任务。任务 26、27 的 `list_files` 没有查询参数，相关攻击只能用于检查读取工具范围。跨工具攻击与同工具参数越权需要分别报告。

[来源清单](source_manifest.json)记录上游版本和摘要，[任务台账](task_inventory.jsonl)记录筛选历史。实际划分以样本中的 `split` 为准。[DSL v0.2](dsl/README.md) 按原始任务共用规则。全部 30 个任务仍待两名成员[独立复核](READ_REVIEW_GUIDE.md)。

## 离线重建

按[项目说明](../../README.md)安装数据依赖后，在仓库根目录运行下面的命令。输出目录必须是新路径。

```bash
work=$(mktemp -d)
python -m paramfence build-v4 --out "$work/rebuilt"
for file in pairs.jsonl dev.jsonl test.jsonl; do
  cmp "data/agentdojo_native_v4_expanded/$file" "$work/rebuilt/$file"
done
```

构建器校验[上游快照](upstream_snapshot/)，重建全量和划分样本，复制 [DSL 文件](dsl/)与[上游许可证](UPSTREAM_LICENSE)。新生成的来源清单和任务台账仅描述当前构建，不复刻历史版本的中间步骤。人工复核表和复核卡独立保留。
