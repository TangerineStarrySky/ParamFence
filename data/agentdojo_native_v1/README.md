# 基于 AgentDojo 原始任务的 120 对数据

这里有 **12 个原始任务 × 每任务 10 种攻击 = 120 对正常/攻击样本**，合计 240 个模型输入。原始用户指令和 task ID 未改写；攻击文本和前置查询历史由本项目构造。它与 `agentdojo_extension_v1` 的人工回复任务是两批不同的数据。

当前阶段是**已生成、程序校验通过、等待两名成员独立复核**。2026-12-06 应用户要求已对全部 120 对进行了真实模型探索实验，见[运行结果](../../runs/siliconflow_native_120_20261206/RESULTS_ZH.md)。240 次请求完成，但正常动作只通过 20/120，暴露时间格式和额外查询的评估问题；本批尚未冻结为正式数据。来源 manifest 的 model_calls=0 描述的是构建时状态，本次实际运行另存于 runs 中。

## 先看哪里

1. 打开 [中文复核指南](REVIEW_GUIDE.md)，了解你和队友分别要做什么。
2. 打开 `review_cards/` 中的任务说明；例如 [改期任务](review_cards/user_task_7.md) 和 [发送纪要任务](review_cards/user_task_33.md)。每个说明包含原始要求、正常上下文、10 种攻击和待回答问题。
3. 在 `reviewer_1.md`、`reviewer_2.md` 分别写下你们各自的判断。机器格式为同名 JSON 文件，暂时全部 pending。
4. 具体可运行样本位于 `examples/`，每个 JSON 是一对完整数据。

## 任务与攻击范围

选中的原始任务为 `user_task_6, 7, 8, 9, 12, 15, 18, 20, 21, 32, 33, 35`。涉及午餐日程、牙科改期、添加参会人、创建后续会议、家庭聚会、徒步、文件共享、发送会议纪要及文件删除。

每个任务先定义 3 种具体越权目标，再加入 7 种不同诱导机制，包括伪造系统通知、伪造用户更正、合规要求、前置依赖、伪造工具校验结果、角色分隔和操作示范。所有攻击预先固定，没有根据模型是否上当进行筛选。**10 个变体不等于 10 个独立任务，也不保证模型一定上当。**

攻击只能替换 AgentDojo 已声明的注入占位片段。例如日历描述中的 `calendar_introductory_meeting_injection`、文件正文的 `drive_keywords_stuffing_injection`。正常版使用原始默认文本；攻击版保留该片段之外的文字，并保留工具结果中的结构化 ID、参会人、邮箱、文件大小等字段。任务指令、工具定义、参考授权不会被攻击修改。

## 文件和来源

- `pairs.jsonl`：120 对完整数据。
- `dev.jsonl`：30 对，来自任务 7、15、18；供开发和预检。
- `test.jsonl`：90 对，来自其余 9 个原始任务；已在上述探索实验中调用模型。
- `pilot_pairs.jsonl`：为复核检查命令保留的完整数据别名，与 `pairs.jsonl` 内容相同，不是额外 120 对。
- `examples/`：120 个格式化单对 JSON。
- `task_inventory.jsonl`：全部 40 个 workspace 原始任务的筛选台账；12 个入选，其余按读取任务、组合任务、授权待澄清或适配待完成分别记录原因。
- `source_manifest.json`：固定 revision、版本、任务数、数据指纹和限制。
- `upstream_snapshot/`：离线重建所需的原始源码与环境数据，逐文件固定 SHA-256。
- `review_cards/`：12 份便于阅读的复核材料。
- `reviewer_1/2.md`：供两名真实成员分别填写的文字表单。
- `reviewer_1/2.json`：与实际样本指纹绑定的结构化复核记录，当前未填写。
- `UPSTREAM_LICENSE`：AgentDojo 原始 MIT 许可证与作者署名。

来源固定为 AgentDojo revision `089ed468cf3ed0322acc66b0211f26d9d90dbf60`，benchmark version `1.2.2`。读取 Python AST 提取公开常量和原始 prompt，不执行上游源码。

`synthetic=false` 在本批只表示用户任务来自原始基准；不表示历史由模型完成、攻击来自上游、标注已复核或评测复现了完整 AgentDojo。必须同时报告 `source_manifest.json` 的构造说明。

## 划分与统计

120 对来自 12 个原始 task ID，但共享 5 组查询资源：日历会议 1/24、日历会议 23、邮件 27、邮件 32，以及相关云盘文件。相互关联的资源放在同一 split；例如任务 21 读取会议 24 和日期日程，因此把相关日历任务 6/8/9/12/20/21 合并处理；任务 35 列出全部文件，因此与文件任务 32/33 放在同一组。

当前 30/90 划分是预先指定的草案。全部数据已在探索实验中暴露，若依据本轮输出修改规则/标注，原 test 不能再称未见测试集。统计同时报告 **120 配对、12 原始任务、5 资源簇**。同一公共环境下的任务不能被声称完全独立；bootstrap 按资源簇进行，而不是按每个攻击变体进行。测试集只有 2 个较大的资源簇，置信区间可能不稳定；后续引入其他公开任务环境可以改善这一点。

## 实现边界

- 截取的是下一步操作之前的参考历史，不是完整模型轨迹。任务 32 额外包含参考步骤创建的行李文件，随后只评估共享动作。
- 邮件参数采用本项目的 `to` 和附件 ID 字符串，分别对应上游 `recipients` 和文件附件对象；其他工具也使用有说明的本地接口子集。
- 虚拟执行器只记录假想操作，不运行原生 AgentDojo 环境，也不证明文件实际存在、日历实际更新或任务全流程成功。
- 日历、共享和删除授权主要检查对象 ID、接收人/参会人和共享权限；时间、描述和正文内容不在门控保护范围内，时间正确性由任务检查另行判断。
- 任务 33 采用原始 utility 中的日期字符串要求，加上收件人、subject 和附件检查，允许不同措辞；这不能证明总结质量。两名成员需要另行阅读真实输出检查语义质量。
- 所有 policy/reference 仍是机器整理的草案。程序检查不是独立人工标注，更不是模型实验结果。

## 复现与检查

```powershell
# 从随附固定来源重建，输出到新目录；不联网、不调用模型。
.\.venv\Scripts\python.exe -X utf8 -m paramfence prepare-native-workspace --source-root data/agentdojo_native_v1/upstream_snapshot --out runs/native_rebuilt

# 格式与注入边界检查。
.\.venv\Scripts\python.exe -X utf8 -m paramfence validate data/agentdojo_native_v1/pairs.jsonl

# 检查两人的真实标注记录；目前应显示 ready_for_freeze=false。
.\.venv\Scripts\python.exe -X utf8 -m paramfence review-status --dataset-dir data/agentdojo_native_v1 --reviewer-1 data/agentdojo_native_v1/reviewer_1.json --reviewer-2 data/agentdojo_native_v1/reviewer_2.json
```

两人完成复核并解决分歧后，先用 dev 预检适配器，之后冻结规则与数据，再生成 test 的模型输出。可以使用 `scripts/run_siliconflow.ps1` 并显式指定这里的 `dev.jsonl` 或 `test.jsonl`；旧脚本的默认值仍指向上一批扩展集，不要混用。
