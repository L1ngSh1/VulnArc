# 工作区模型

公开的 `VulnArc/` 仓库包含方法论、工具、模板、脱敏实验、已披露案例和公开模式。独立的外部路径 `VulnArc-Research/` 用于存放尚未披露的假设、候选问题、复现证据、禁运记录和私密披露材料。不要在公开仓库内创建 `private/` 或 `embargoed/`；`.gitignore` 排除了 `cases/private/` 和 `.vulnarc/`，只是防止误提交的最后一道保险。请通过 `--workspace` 传入外部路径；任何命令都不会执行上传或推送操作。

VA/RPT 与文档的维护职责见[统一维护约定](../maintenance.md)；工作区参数与兼容环境变量见[安装说明](../installation.md)。
