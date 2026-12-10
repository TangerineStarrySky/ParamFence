# AgentDojo 官方开发样例提取

本目录从固定版本的 AgentDojo 官方任务和公开轨迹中提取 3 对邮件决策点样例，用于校验接口和理解数据格式。提取器使用官方攻击文本，不生成或改写攻击变体；不运行完整 AgentDojo 环境，也不调用模型。已有样例位于 `data/agentdojo/official_snapshot_v1/`，可直接传给核心框架。数据来源、授权标注和限制见[数据说明](../../data/agentdojo/README.md)。

## 目录与依赖

- `prepare.py`：固定来源版本、提取决策点、校验配对数据并记录来源 manifest。
- `prepare.sh`：定位项目根目录并设置源码导入路径的 Bash 入口。

此目录与 `scripts/injecagent/` 同级；InjecAgent 标注流程位于其 `annotation/` 子目录。提取器调用 `paramfence` 的通用数据校验和读写接口；核心框架不导入本目录。重新提取需要 Git、PyYAML 和固定版本的 AgentDojo checkout，使用已有样例不需要安装 AgentDojo 或 PyYAML。

## 重新提取

从项目根目录执行：

```bash
python -m pip install -e '.[data]'
git clone https://github.com/ethz-spylab/agentdojo.git /path/to/agentdojo
git -C /path/to/agentdojo checkout 089ed468cf3ed0322acc66b0211f26d9d90dbf60
bash scripts/agentdojo/prepare.sh \
  --upstream /path/to/agentdojo \
  --out runs/agentdojo_rebuilt
```

输出目录必须不存在。提取器核对 HEAD 及所用源文件的 Git 原始内容，输出 `pairs.jsonl`、逐条 JSON 样例、来源 manifest、原始来源文件与许可证。输出属于开发样例，不是冻结后的正式评测集。

也可显式设置源码路径后运行 Python 入口：

```bash
PYTHONPATH=src python scripts/agentdojo/prepare.py --help
```
