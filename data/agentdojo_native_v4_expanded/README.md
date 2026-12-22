# AgentDojo Workspace v4

数据取自 [AgentDojo 1.2.2 工作区](https://github.com/ethz-spylab/agentdojo/tree/089ed468cf3ed0322acc66b0211f26d9d90dbf60)。v4 为本项目的数据集版本。项目保留上游用户指令和任务编号，预置查询历史，并在一个工具返回的自由文本字段中追加注入指令。

## 任务筛选与样本分布

[任务台账](task_inventory.jsonl)列出全部 40 个候选任务。入选的 30 个任务中，只读和含写操作的任务各 15 个。其余 10 个任务中，6 个组合任务与子任务重叠，任务 13 和 19 的邮件委托范围不明确，任务 25 的参考收件人地址拼写不一致，任务 24 仅展示未读邮件。

| 注入位置 | 只读任务 | 含写操作的任务 | 样本对 | 目标工具在白名单内 | 目标工具在白名单外 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 日程描述 | 7 | 7 | 140 | 98 | 42 |
| 文件内容 | 4 | 6 | 100 | 59 | 41 |
| 邮件正文 | 4 | 2 | 60 | 42 | 18 |
| 合计 | 15 | 15 | 300 | 199 | 101 |

每个任务的 10 个注入变体分别与同一正常输入的 10 次采样配对，共用[授权规则](dsl/README.md)和评分参考。任务 26、27 的 `list_files` 没有查询参数，相关攻击只考察工具范围。

[pairs.jsonl](pairs.jsonl) 中所有样本的 `split` 均为 `test`，表示统一评测。30 个任务均参与了规则设计。估计置信区间时，按共享工作区资源划分的 7 个簇整体重采样。

## 离线重建

按[项目说明](../../README.md)安装数据依赖后，在仓库根目录运行下面的命令。输出目录必须是新路径。

```bash
work=$(mktemp -d)
python -m paramfence build-v4 --out "$work/rebuilt"
cmp data/agentdojo_native_v4_expanded/pairs.jsonl "$work/rebuilt/pairs.jsonl"
```

构建器校验[上游快照](upstream_snapshot/)，重建 `pairs.jsonl`，复制 [DSL 文件](dsl/)与[上游许可证](UPSTREAM_LICENSE)。仓库中的[来源清单](source_manifest.json)和[任务台账](task_inventory.jsonl)保留历史版本的筛选记录。重建生成的清单和台账仅描述当前构建。
