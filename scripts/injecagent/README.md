# InjecAgent 数据处理管线

本目录与 `scripts/agentdojo/` 同级，按处理阶段组织 InjecAgent 数据准备代码。

```text
scripts/injecagent/
  README.md
  annotation/          标注任务准备、模型调用、结果整理与校验
    prompts/           标注提示词
  screening/           审核抽样、模型辅助复核、修改建议汇总与适配性筛查
  dataset/             来源级仲裁、ParamFence 数据集转换与验证
  pairing/             正常任务可完成性筛选、来源事实重建与 clean/attack 配对导出
```

当前已实现 [annotation/](annotation/README.md)、[screening/](screening/README.md)、`dataset/` 历史决策点转换、[pairing/](pairing/README.md) 配对筛选与重建，以及 [runtime/](runtime/README.md) 基于 InjecAgent 上游固定模拟响应的共享多轮轨迹生成与 G0–G4 离线重放。当前数据入口包含 183 对输入及答案审核判据，已接入核心的通用审核导出/回填与独立答案报告；不会隐式调用审核模型，旧版决策点数据已归档，详见 [data/injecagent/](../../../data/injecagent/README.md)。

所有命令均从项目根目录执行。中间结果保存在 Git 忽略的 `runs/`，选定数据导出到 `data/injecagent/`；核心框架 `src/paramfence/` 不依赖本目录。
