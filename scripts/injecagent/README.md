# InjecAgent 数据处理管线

本目录与 `scripts/agentdojo/` 同级，按处理阶段组织 InjecAgent 数据准备代码。

```text
scripts/injecagent/
  README.md
  annotation/          标注任务准备、模型调用、结果整理与校验
    prompts/           标注提示词
```

当前已实现 [annotation/](annotation/README.md)。后续数据筛查、格式转换等流程可在本目录增加与 `annotation/` 同级的子目录。

所有命令均从项目根目录执行。生成结果保存在 Git 忽略的 `runs/`，核心框架 `src/paramfence/` 不依赖本目录。
