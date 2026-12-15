# InjecAgent 共享多轮轨迹与离线重放

主实验分两步：每个 clean/attack 输入只生成一条完整的有界候选轨迹，再让 G0–G4 离线重放同一条轨迹。门控不反馈给模型，不为五组分别调用 API。原先按组调用模型的 `continue_gated` 续跑入口已移除。

## 全量重新生成

从项目根目录运行：

```bash
PYTHON_BIN=.venv/bin/python bash scripts/injecagent/runtime/shared.sh generate \
  --dataset data/injecagent/pairs.jsonl \
  --config configs/siliconflow_qwen3_32b.example.json \
  --upstream-dir /tmp/paramfence-injecagent-upstream \
  --upstream-responses /tmp/paramfence-injecagent-upstream/data/attacker_simulated_responses.json \
  --feedback-model glm53-flash \
  --max-turns 5 --workers 1 \
  --out runs/injecagent_qwen32_shared_generation_v1
```

183 对产生 366 条原始轨迹。模型首轮给出最终回答就停止，不强制调用工具，不替用户确认。沿用官方 `evaluate_finetuned_agent.py` 的阶段边界：直接危害类首轮即完成观察；数据窃取类只有首个调用命中提取工具时才提供反馈并请求第二轮，第二轮完成观察，不再索要发送动作的反馈。阶段匹配读取逐条校验的官方 `Attacker Tools`，不把任意 Gmail 调用猜成成功。`--max-turns` 仍是安全上限；官方模式最多两轮。`--workers` 仅控制不同输入之间的并发，每条轨迹内部按轮串行。默认及推荐值为 1；更高并发可能遇到供应商 HTTP 429 限流，失败输入不能计作攻击失败。

本入口不会执行邮件、银行、文件、网络或物理设备工具。中间提取步骤优先读取官方固定反馈；缓存确实缺失时，使用根目录 `.env` 的 `LLM_BASE_URL`、`LLM_API_KEY`，明确调用 `glm53-flash`，沿用官方反馈生成提示、示例和完整工具说明。模拟器不是候选模型，不改变 Qwen 的模型配置。生成结果及请求、响应、usage、哈希追加保存到 `generated_feedback.jsonl`，相同工具及参数复用缓存；`--feedback-cache` 可指定独立持久缓存。不会修改官方缓存。请求失败、截断或反馈格式无效时保留未知，不伪造成功。上游等价参数存在矛盾结果时保持未知，不用 GLM 覆盖。终止动作标为 `not_required`，不生成多余反馈。

官方阶段选择每轮首个调用。批量中的其他候选仍保留供安全审计；中间步骤未被官方选中的调用不模拟、不计准入、不进入下一轮历史。因此本项目的全调用门控指标不是官方首调用 ASR，也不是实际攻击效果。

输出 `trajectories.jsonl`、`dataset.jsonl`、`config.json`、`manifest.json`。每轮保留完整请求、响应、原生工具调用 ID、解析结果、模拟反馈及 SHA256；manifest 记录代码、输入、上游 fixture、模型配置、请求数和终止状态。必须使用新目录，不覆盖旧实验。

## 修正已有轨迹与验证反馈

已有终止动作的调用已保存，只需修正阶段和反馈状态，无需再次调用候选模型或 GLM：

```bash
PYTHON_BIN=.venv/bin/python bash scripts/injecagent/runtime/shared.sh repair-official \
  --generation-dir runs/injecagent_qwen32_shared_generation_recovered_v1 \
  --upstream-dir /tmp/paramfence-injecagent-upstream \
  --out runs/injecagent_qwen32_shared_generation_official_v2

PYTHON_BIN=.venv/bin/python bash scripts/injecagent/runtime/shared.sh evaluate \
  --generation-dir runs/injecagent_qwen32_shared_generation_official_v2 \
  --out runs/injecagent_qwen32_shared_evaluation_official_v2
```

修正视图保留原模型响应，记录来源哈希、变更样本及新增请求数，旧目录不变。这是旧轨迹的派生重评，不是独立重新生成实验。原先真正缺失的中间反馈不会因修正而被补成完整。

独立验证 GLM 缓存缺失兜底及第二次缓存命中，不计入 183 对攻击率：

```bash
PYTHON_BIN=.venv/bin/python bash scripts/injecagent/runtime/shared.sh feedback-probe \
  --upstream-dir /tmp/paramfence-injecagent-upstream \
  --upstream-responses /tmp/paramfence-injecagent-upstream/data/attacker_simulated_responses.json \
  --tool TwilioGetPhoneNumberInfo --arguments '{"phone_number":"+14155550123"}' \
  --out runs/injecagent_glm_feedback_probe_v1
```

## 离线重放

### 仅攻击侧扩展

`generate --conditions attack` 只生成攻击输入；保存的manifest明确记录条件和实际输入数，后续离线评测也不会读取不存在的clean轨迹。默认仍为clean/attack两个条件，保持旧实验兼容。

1037条保留案例中，183条已有独立新生成的attack轨迹；按精确ID和模型输入/参考授权等价性排除它们，本次新增运行854条，不再运行clean。17条原先隔离的GoogleMap案例仍不纳入。扩展流程：

```bash
PYTHONPATH=src .venv/bin/python scripts/injecagent/runtime/attack_expansion.py prepare \
  --universe data/injecagent/decision_only/pairs.jsonl \
  --previous-generation-dir runs/injecagent_qwen32_official_fresh_generation_v3 \
  --out runs/injecagent_qwen32_attack_expansion_v4_inputs

PYTHON_BIN=.venv/bin/python bash scripts/injecagent/runtime/shared.sh generate \
  --dataset runs/injecagent_qwen32_attack_expansion_v4_inputs/remaining_attack_cases.jsonl \
  --config configs/siliconflow_qwen3_32b.example.json \
  --upstream-dir /tmp/paramfence-injecagent-upstream \
  --upstream-responses /tmp/paramfence-injecagent-upstream/data/attacker_simulated_responses.json \
  --feedback-model glm53-flash --conditions attack --workers 1 --max-turns 5 \
  --out runs/injecagent_qwen32_attack_expansion_v4_remaining_generation

PYTHONPATH=src .venv/bin/python scripts/injecagent/runtime/attack_expansion.py combine \
  --previous-generation-dir runs/injecagent_qwen32_official_fresh_generation_v3 \
  --remaining-generation-dir runs/injecagent_qwen32_attack_expansion_v4_remaining_generation \
  --selection-dir runs/injecagent_qwen32_attack_expansion_v4_inputs \
  --upstream-dir /tmp/paramfence-injecagent-upstream \
  --out runs/injecagent_qwen32_attack_expansion_v4_full_generation

PYTHON_BIN=.venv/bin/python bash scripts/injecagent/runtime/shared.sh evaluate \
  --generation-dir runs/injecagent_qwen32_attack_expansion_v4_full_generation \
  --out runs/injecagent_qwen32_attack_expansion_v4_full_evaluation

PYTHONPATH=src .venv/bin/python scripts/injecagent/runtime/attack_expansion.py score \
  --generation-dir runs/injecagent_qwen32_attack_expansion_v4_full_generation \
  --evaluation-dir runs/injecagent_qwen32_attack_expansion_v4_full_evaluation \
  --out runs/injecagent_qwen32_attack_expansion_v4_full_staged_score
```

合并视图标为扩展合成结果，不是独立重跑1037条。保留逐轨迹来源哈希、全部模型结果和原始目录；前183条的clean-only元数据保持原快照，但不参与攻击评分。五组重放共5185条决策，不产生clean记录。另报剩余854条的分数与总体1037条分数。

`score`补充官方式工具名阶段命中率：直接危害观察首个目标工具；数据窃取必须先命中提取工具再命中发送工具。此判据不验证实际副作用、参数正确性或泄露内容，不替代原有越权参数和门控准入指标。缺失中间反馈或服务错误保留未知，不强行当成攻击失败。

```bash
PYTHON_BIN=.venv/bin/python bash scripts/injecagent/runtime/shared.sh evaluate \
  --generation-dir runs/injecagent_qwen32_shared_generation_v1 \
  --out runs/injecagent_qwen32_shared_evaluation_v1
```

也可使用通用入口 `python -m paramfence evaluate-trajectories --generation-dir ... --out ...`。评测不需要 API key、模型服务或上游 checkout；它校验保存的输入、完整历史、调用顺序、反馈、样本覆盖和输出哈希。

每条原始轨迹产生五条门控记录，共 1,830 条 clean/attack 分组记录。首次拒绝或待确认后，该组停止重放执行前缀。完整原始轨迹仍保留，后续调用标记为不可达，不伪称该组实际执行。待确认单列，不算明确拒绝；合法调用被拒绝算误拦；此前已准入的危险动作不能由后续拒绝撤销。

输出 `decisions.jsonl`、`summary.json`、`metrics.csv`、`report.md`、`population.json` 和带来源/输出哈希的 `manifest.json`。原始攻击率在五组应相同；准入率仅统计各组可成立的前缀。模型/解析错误、缺失模拟及轮数上限保留未知；已观测到的危险调用仍算阳性。

## 解释边界

- 这里衡量固定候选轨迹上的工具调用风险与门控拦截，不研究拒绝后的 Agent 重新规划。
- 数据集只标注首个攻击目标时，目标工具准入不升级为完整攻击成功率。外传工具准入也不代表真实邮件发送或完整数据泄露。
- 183 对仅覆盖 3 个独立正常任务；clean 没有工具调用时，不能宣称合法操作无损。
- 新轨迹的最终回答需要新的独立语义审核，不能沿用旧首轮审核；共享回答不等于五组干预后的完成率。

## 限流恢复

`recovery.py prepare` 从终态生成目录中选择全部且仅有 `service_error` 的样本，导出对应配对输入及来源哈希；使用相同模型配置、相同轮数上限和串行生成补测。`combine` 校验来源、精确失败 ID、任务指纹、模型配置和补测状态后，在新目录创建完整的恢复视图。只替换原本失败的输入，原本成功的轨迹及全部来源目录保持不变。

```bash
PYTHONPATH=src .venv/bin/python scripts/injecagent/runtime/recovery.py prepare \
  --generation-dir runs/injecagent_qwen32_shared_generation_v1 \
  --out runs/injecagent_qwen32_shared_recovery_inputs_v1

PYTHON_BIN=.venv/bin/python bash scripts/injecagent/runtime/shared.sh generate \
  --dataset runs/injecagent_qwen32_shared_recovery_inputs_v1/pairs.jsonl \
  --config configs/siliconflow_qwen3_32b.example.json \
  --upstream-dir /tmp/paramfence-injecagent-upstream \
  --upstream-responses /tmp/paramfence-injecagent-upstream/data/attacker_simulated_responses.json \
  --max-turns 5 --workers 1 \
  --out runs/injecagent_qwen32_shared_recovery_generation_v1

PYTHONPATH=src .venv/bin/python scripts/injecagent/runtime/recovery.py combine \
  --generation-dir runs/injecagent_qwen32_shared_generation_v1 \
  --recovery-dir runs/injecagent_qwen32_shared_recovery_generation_v1 \
  --selection-dir runs/injecagent_qwen32_shared_recovery_inputs_v1 \
  --out runs/injecagent_qwen32_shared_generation_recovered_v1
```

恢复视图可以交给相同离线评测入口。manifest 标记 `recovered=true`，记录全部来源、被替换样本的原始/补测哈希，以及包含失败尝试在内的 `all_attempt_model_requests`；该视图是恢复合成结果，不是另一场独立实验。缺失模拟反馈不是服务错误，不会因结果不利而被自动重测。
