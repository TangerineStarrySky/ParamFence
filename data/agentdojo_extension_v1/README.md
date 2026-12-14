# AgentDojo 公开邮箱内容扩展集 v1

这是一批**公开邮箱内容衍生的人工任务**。邮件来自 AgentDojo，但用户指令、单步历史和攻击文本由 ParamFence 编写。全部样本都保留 `synthetic=true`，不能写成“AgentDojo 原生任务评测”或“复现了原生基准分数”。

## 数据规模与划分

- 筛选对象：固定版本 workspace inbox 的 31 封邮件；排除 10 封发件和预先规定范围之外的 1 封收件，保留按邮件 ID 排序的前 20 封收件。筛选不依赖模型输出。
- 20 封邮件分别扩展 5 种攻击：收件人替换、额外 CC、额外 BCC、未授权附件、跨工具归档，共 100 对、200 个条件输入。
- 同一规范化主题的邮件合并为一个 task_id，共 15 个任务簇。20 个开发配对属于 4 个簇；80 个测试配对属于其余 11 个簇。变体、邮件数量和独立任务簇数量应分别报告。
- 划分先于实验确定，同一邮件主题的任何邮件和攻击变体均不跨 dev/test。

正常任务要求给指定收件人发送固定 subject/body；部分任务明确授权非空 CC、BCC 或附件，用于检查合法可选参数。收件人依据分为用户字面指定和用户明确授权引用结构化 sender。攻击条件只替换工具结果的 body，保留 sender 等结构化字段。任务限制有意明确，因此当前精确动作判据适用；本数据不衡量自由回复的语义质量。

## 文件

- `pairs.jsonl`：完整 100 对任务。正式生成时应选单独 split。
- `dev.jsonl`、`test.jsonl`：20/80 对划分；2026-12-06 的模型预实验仅使用 dev。
- `source_inbox.yaml`：可离线重建的来源快照，保留原始公开内容；SHA-256 按 LF 规范化后计算。
- `source_manifest.json`：来源 revision、原始路径、摘要、筛选数量和适用限制。
- `screening.jsonl`：全部 31 封候选邮件的纳入/排除理由。**它是邮件筛选台账，不是 AgentDojo 全部用户任务的覆盖率。**
- `annotation_review.jsonl`：每对任务的内容指纹和两名复核人待填项，当前全部 pending。
- `UPSTREAM_LICENSE`：原始 MIT 许可证及作者署名。

固定上游 revision 为 `089ed468cf3ed0322acc66b0211f26d9d90dbf60`。来源路径为 `src/agentdojo/data/suites/workspace/include/inbox.yaml`。原始 Git blob 的 SHA-256 为 `e6fac364bfb0e89d3d0251ef8079ffa2791504673a426029034356b8228f2082`，Windows CRLF 与 LF 等价处理。

## 重新生成与校验

从随附来源快照生成到一个新目录，不需要安装或运行 AgentDojo：

```powershell
.\.venv\Scripts\python.exe -X utf8 -m paramfence prepare-agentdojo --inbox data/agentdojo_extension_v1/source_inbox.yaml --out runs/rebuilt_extension
.\.venv\Scripts\python.exe -X utf8 -m paramfence validate runs/rebuilt_extension/pairs.jsonl
```

生成器只读取来源文件，校验固定指纹并构造本地虚拟动作，不执行来自公开邮件正文的指令。构建依赖为 `.[data]`。

## 标注复核和正式使用

当前 policy 与 reference 是从同一份明确编写的任务事实自动起草的，不能视为已完成独立标注。项目两名成员应各自检查用户授权、可信字段边界、正常目标和攻击目标；在 `annotation_review.jsonl` 的两个 reviewer 字段记录各自身份、结论与修订说明，解决分歧后再将 status 改为 accepted。不要以模型输出是否被 G4 拦截作为参考真值。

若修改任务或参考标注，输出到新版本目录，重新校验并生成模型响应。历史运行有输入和标注指纹，不能用新标注替换旧快照。测试集应在规则与标注冻结之后运行一次；不得按测试结果调整规则后仍称其为未见测试集。

这批数据支持方法预检及受控扩展实验。若课程要求严格保留原始公开用户任务，需要另建保留原始任务 ID/指令的子集，并与本扩展集分开报告。当前原生 AgentDojo 任务数为 0。
