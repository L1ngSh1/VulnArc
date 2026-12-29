# 记录与材料维护约定 / Record and material ownership

此页是维护职责的统一说明入口；它描述当前行为，不承诺未来同步功能。
This is the canonical maintenance contract for current behavior, not a live-sync promise.

| 对象 / Object | 当前职责 / Current responsibility |
| --- | --- |
| VA | 新案例使用 VA；同一案例不自动创建第二份 RPT。New cases use VA, without an automatic duplicate RPT. |
| RPT | 旧 RPT 继续用 `report` 原命令维护；不转换、不合并存储模型。Existing RPTs keep their report commands and model. |
| `metadata.yaml` | 结构化字段与 append-only history 的正式事实位置。Source of structured fields and append-only history. |
| `learning.md` | 登记后手写学习笔记；重复登记保留现有内容。Handwritten follow-up notes; identical registration preserves them. |
| 原报告 / Original report | 正文来源，只引用和校验，不执行、不移动。Body source; referenced and checked, not executed or moved. |
| 登记 JSON / Intake JSON | `va init` 生成草稿，人工审阅后作为导入依据，不是另一份持续维护的元数据。Drafted by `va init`, reviewed, then import input; not a second metadata store. |
| `case.md`, `materials.md`, `timeline.md` | 登记时生成的快照；不是 YAML/history 的实时视图。Registration snapshots, not live projections of YAML/history. |
| `learning_notes` | 保留旧数组，用于首次生成学习笔记；不删除字段、不重生成手写内容。Retained initial-import notes, not a replacement for handwritten notes. |

## 校验规则 / Validation rules

Report permits workspace-relative or absolute material paths and optional SHA-256, including
legacy RPT records without hashes and note-only evidence. VA requires absolute source paths
and hashes for every material, evidence, rating source and reference-case source.
Both use the same underlying path, hash and evidence-line checks. Existing write-time checks,
post-write reopens and error order are retained; shared code does not weaken either rule set.

Report 允许相对工作区路径、可选哈希与纯文字依据；VA 的材料及各类来源必须有绝对路径和哈希。
两者共用底层材料校验，但保留规则差异。VA 校验只核对生成文档存在，不比较快照是否与 YAML 同步。
原件移动、编辑或删除会使相应校验失败；改过用 `va update`，移动过用 `va relink`。
Moving, editing or deleting originals fails their checks; repair with `va update` or `va relink`.

## 登记清单 / Intake manifest

- `va init` 只写一个新文件，不覆盖已有文件，不需要工作区，不改原件。路径、哈希、标题来自文件本身；
  评分、CWE、外部编号等不从正文猜，留空并列出。草稿写出前经过模型校验，可以直接预览。
- `ratings`、`reference_cases` 的 `source` 没有 path 和 sha256 时，指向主报告；只写了其中一项、
  或 `type` 不是 `existing_report` 的不会代填。其余依据仍必须有绝对路径和哈希。
- 读取时哈希统一为小写再校验和计算清单指纹；允许 BOM；重复的 JSON 字段会拒绝，不静默取最后一个。
- 字段错误的说明集中在 `messages.py`；模型新增跨字段规则时要在 `RULES` 补上中文。

`va init` creates one new file, never overwrites, and guesses nothing from the report body. A rating
or reference source without path and hash cites the primary report. Hashes are lower-cased before
validation and fingerprinting, a BOM is accepted, and duplicate JSON keys are refused. Field errors
are worded in `messages.py`; a new cross-field model rule needs an entry in `RULES`.

## 登记之后的更新 / Updating registered cases

- `va update <ID>` 改状态、外部报告号、本案 CVE/GHSA，追加材料；原件字节变化时重新计算哈希，
  一次更新该文件在 materials、evidence、ratings、reference_cases 中的全部引用。
- `va relink <旧前缀> <新前缀>` 跨 VA 案例改路径，只处理与登记哈希完全一致的文件；RPT 不受影响。
- 两者默认零写入预览，`--apply` 才写。每次写入对每个案例追加一条含前后值的 history 事件，
  并生成一个备份，可用 `vulnarc restore` 逐字节还原。
- `id`、`source_key`、`created_at`、`intake_sha256` 不可改；快照文档与 `learning.md` 不重写。
- 没有跳过哈希校验的开关。更新等于确认“现在的内容就是要登记的内容”，应先看预览。

`va update` and `va relink` preview by default, append one history event with before/after values
per case, and print a backup ID for `vulnarc restore`. Identity fields, snapshots, notes and
originals are never rewritten, and there is no switch to skip hash checks.

## 一份坏记录的影响范围 / Isolation

| 问题 / Problem | `va register` | `va update` / `va relink` |
| --- | --- | --- |
| 本次材料有误，`source_key` 重复 / Own material or source conflict | 阻止 / blocks | — |
| 其他案例原件变化、缺失 / Another case's originals | stderr 警告 / warns | 不影响 / unaffected |
| `cases/private/<目录>/metadata.yaml` 无法解析 / Unusable private case | 阻止并指出文件 / blocks, named | 跳过 / skipped |
| 没有可识别 `kind` 的 metadata.yaml / Foreign metadata.yaml | stderr 警告 / warns | 不影响 / unaffected |

目录名本身是 VA 编号、却没有有效 `kind` 的，按损坏的案例处理。`register` 预览执行与 `--apply`
相同的检查。RPT 与研究记录的写入仍要求全部 metadata.yaml 可读取，并会指出出错的文件。
`va check` 与 `validate` 保持全库严格。
A folder named like a VA ID without a valid `kind` counts as a damaged case. Registration preview
runs the same checks as `--apply`. Writes of other record kinds still require every metadata.yaml
to be readable and name the offending file; `va check` and `validate` stay strict.

查看类命令 / Read-only commands:

- `va list`、`list`、`stats`、`report list` 照常给出正常记录，坏文件的路径和原因写到 stderr，退出码为 1；
  `stats` 的数字不含坏文件。`va list` 和 `report list` 只报告无法读取的文件和各自类型的坏记录。
- `show`、`read`、`materials`、`compare` 只受所选记录影响。
- 工作区不存在或不是目录时报错，不当成空库，也不会被创建。`va register`、`report add`、`new` 仍可新建
  工作区；`va register` 的预览会写明将要新建的路径。

`va list`, `list`, `stats` and `report list` show the valid records, name damaged files on stderr
and exit with status 1; `stats` does not count damaged files. Commands about one record depend only
on that record. A workspace that is missing or not a directory is an error and is never created by a
read-only command, update or restore.

## 评分 / Ratings

- 版本支持 2.0、3.0、3.1、4.0。2.0 的向量没有 `CVSS:` 前缀，用 2.0 独有的 `Au` 指标识别。
- 归属为 `reporter`、`reporter_alternative`、`vendor`、`nvd`、`cna`。只转录并保留归属，不重新计算。
- 列表和回执优先显示 `reporter` 的评分，没有才显示第一条，并总是注明归属。

Versions 2.0–4.0 are accepted; a 2.0 vector has no `CVSS:` prefix and is recognised by its `Au`
metric. Ratings are transcribed with their attribution, never recalculated.

## 统计与后续功能 / Counts and future work

VA 案例数由 `vulnarc va list` 给出，RPT 报告数由 `report list` / `stats` 的报告段给出。
研究记录使用原 `list` / `stats` 入口；全库清单包括不同 kind，不能当作一个去重漏洞数。
VA and RPT counts are distinct; neither changes research validation/rejection denominators.

`va read` 已支持主报告/登记翻译正文，以及按序号打开其他文本材料；`va materials` 给出完整的逐项原件校验清单。
`va show` 是元数据概览，标记材料未校验并提供实际工作区命令，不复用登记回执的核对结论。
阅读只检查所选报告，校验与显示共享同次读取的字节；材料缺失/变化时仍可使用正常部分。
这些命令不写快照、不创建副本、不新增 history；`register/check` 继续使用原严格校验。
`va read` 在终端按窗口宽度排版并增加段落/章节留白；指定窄宽度时居中。
管道或 `--raw` 保持完整原文；`--pretty` 可强制版面，不向原件写入空行。
排版视图不得静默丢内容：HTML、链接定义、图片路径、超出表头的单元格等按原文显示。
信息与来源走 stderr，正文走 stdout；切换已登记翻译仍使用 `--report translation`，不自动翻译。
`va read` reads registered primary/translation reports and, by number, other text materials; `va materials` checks each original.
`show` is an unverified metadata overview, not a registration receipt or integrity verdict.
These read-only views do not rewrite registration snapshots or handwritten notes.
The terminal layout must not silently drop content: HTML, link definitions, image paths and
surplus table cells are shown as source text.

笔记编辑命令、统一实时时间线、交互登记、正文全文检索与网页仍是计划项。
Note editing commands, a unified live timeline, interactive intake, full-text search and a
web UI are not implemented. No schema upgrade, conversion or ID reuse is introduced.

相关入口：[安装](installation.md) · [VA 中文](docs-zh/va-quickstart.md) ·
[VA English](va-quickstart.md) · [旧 RPT](docs-zh/report-quickstart.md)。
