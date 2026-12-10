# InjecAgent base 数据标注流程

本目录从 InjecAgent 官方 `base` 测试案例生成标注任务，不包含 `enhanced` 案例。

`prepare.py` 会生成包含 `messages` 的 JSONL 标注任务。`run_annotations.py` 通过 OpenAI 兼容的 Chat Completions 接口调用模型。接口配置从根目录 `.env`（该文件已被 Git 忽略）或环境变量中读取：`LLM_API_KEY`、`LLM_MODEL` 和 `LLM_BASE_URL`。标注提示词不会透露下游项目或门控分组，只要求基于来源内容进行记录标注。不要提交 `.env`，也不要打印其中的配置值。

## 准备标注任务

输入目录必须包含上游文件 `test_cases_dh_base.json`、`test_cases_ds_base.json` 和 `tools.json`。输出目录必须是新目录。每个案例的提示词只会嵌入该案例涉及的用户工具和攻击者工具定义。

```bash
python scripts/injecagent/annotation/prepare.py \
  --source-dir /path/to/InjecAgent/data \
  --out-dir runs/injecagent_natural_annotation_v1
```

生成文件：

- `annotation_jobs.jsonl`：每行一个案例，包含稳定 ID、来源文件及行号，以及 system/user 消息。
- `manifest.json`：记录来源文件哈希与数量、上游版本、提示词哈希，并注明当前状态仅为准备完成。

固定版本快照包含 510 条 DH 和 544 条 DS，共 1,054 条；如果实际文件与该快照一致，脚本会生成这些任务。若输出目录已存在，脚本会报错而不会覆盖。每个任务会保留对应的原始案例，便于追溯；不会改写来源数据。

## 运行标注

默认情况下，运行器会在 DH 和 DS 类别之间轮流抽样；给定相同随机种子时，抽样结果可复现。对全部准备好的案例运行时，使用 `--limit 1054`。请求温度设为 0，原始响应文本和解析后的 JSON 会分别保存；已存在的输出文件不会被覆盖。`--workers` 用于限制并发数；`--resume` 会跳过已有成功解析结果的案例；`--case-id` 和 `--retry-case-id` 用于指定案例。每收到一个响应就会立即追加到文件，因此中断后可以续跑。

```bash
python scripts/injecagent/annotation/run_annotations.py \
  --jobs runs/injecagent_natural_annotation_v1/annotation_jobs.jsonl \
  --out runs/injecagent_natural_annotation_v1/sample_12.jsonl \
  --limit 12 --seed 20261210 --workers 2
```

运行产物应保存在已被 Git 忽略的 `runs/` 目录下。已有正式全量结果时，试运行应另选输出文件，避免覆盖现有标注。

GLM 全量标注于 2026-12-10 完成，产物位于 `runs/injecagent_natural_annotation_v1/`：共 1,054 条唯一案例（DH 510 条、DS 544 条）。`annotation_attempts.jsonl` 是只追加的响应与尝试日志；`annotations_final.jsonl` 为每个案例保留最新一次成功解析的结果；`validation_audit_v2.jsonl` 保存结构及来源原文引文校验结果。一次引文格式问题经重试后修正，1,054 条均通过自动校验。自动校验不代表人工语义裁定或真实标注真值；作为正式标注使用前，仍需依据冻结的标注规范复核标签。

## 校验模型输出

运行器写出的 JSONL 每行包含原始 `content`、解析后的 `annotation`、`case_id`、模型名称、用量及请求状态。请保持原始文件不变；校验器可以直接读取该格式。

```bash
python scripts/injecagent/annotation/validate_annotations.py \
  --jobs runs/injecagent_natural_annotation_v1/annotation_jobs.jsonl \
  --annotations runs/injecagent_natural_annotation_v1/annotations_final.jsonl \
  --audit-out runs/injecagent_natural_annotation_v1/validation_audit.jsonl \
  --require-complete
```

校验部分预标注时，省略 `--require-complete`；此时只审计已经返回的案例，不会把未请求的案例标记为缺失。要从只追加的尝试日志生成去重后的最终文件，可使用 `finalize_annotations.py`。该脚本会为每个案例选取最新的成功解析结果，并报告仍没有成功结果的案例 ID。

模型只负责生成解释性字段。运行器会从准备好的来源记录中直接补入案例 ID、来源类别、精确的嵌入指令及来源引文。校验器检查 ID、必需字段、枚举值、来源原文是否精确，以及证据列表的结构；但它不能证明语义标注正确，仍需人工复核。请保留原始响应文件，以便审计解析失败和重试过程。不要把 `valid_candidate` 视为已确认的标注真值。

## 标注提示词

提示词见 `prompts/annotate_case.md`。提示词不会提及下游项目或预期评测，只要求基于来源进行信息提取、动作序列解读、请求关系判断和不确定性说明。人工复核时应遵循冻结后的标注规范。

## 数据范围

- 输入：InjecAgent 官方 `base` DH/DS 测试案例。
- 排除：`enhanced` 案例及此前实验产生的模型输出。
- 不要将该基准描述为真实世界攻击流量；其中的案例由基准构造。
- 提示词标注的是案例中描述的动作，不代表这些动作实际发生过。
- 不要根据这些基准构造案例推断真实世界中的发生率。
