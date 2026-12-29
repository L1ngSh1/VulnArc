# 第一份 VA：从既有报告到本地档案

VA 是内部案例编号，不等于 CVE，也不表示厂商已接受。
当前入口是正式安装包的 `vulnarc va`，不是网页表单。
安装见[统一安装说明](../installation.md)；维护职责见[统一约定](../maintenance.md)。

```bash
vulnarc va init /absolute/path/to/report.md --output /absolute/path/to/reviewed-intake.json
vulnarc va register /absolute/path/to/reviewed-intake.json --workspace /absolute/path/to/private-workspace
vulnarc va register /absolute/path/to/reviewed-intake.json --workspace /absolute/path/to/private-workspace --apply
vulnarc va list --workspace /absolute/path/to/private-workspace
vulnarc va show VA-2026-0001 --workspace /absolute/path/to/private-workspace
vulnarc va check --workspace /absolute/path/to/private-workspace
```

先用 `va init` 生成清单并核对，再预览，再 `--apply`。成功落盘、重新读取并核对原件哈希后才显示分配回执。
同一份清单重复登记复用原编号，不覆盖手写笔记和之后的更新；清单内容变化时拒绝，改用 `va update`。
预览执行与 `--apply` 相同的检查。其他案例的问题只在 stderr 警告；`cases/private` 下无法解析的记录
仍会阻止登记，并指出是哪个文件。
失败或删除后的编号不回收，允许跳号。年度使用 Asia/Shanghai。

## 从报告生成清单：va init

不用手写路径和哈希。在哪个文件夹运行，草稿就生成在哪里：

```bash
WS="/absolute/path/to/private workspace"
vulnarc va init /absolute/path/to/报告.md --translation /absolute/path/to/报告.zh.md --add poc=/absolute/path/to/poc.py
# 打开 报告.intake.json 核对、补全，再预览和登记：
vulnarc va register 报告.intake.json --workspace "$WS"
vulnarc va register 报告.intake.json --workspace "$WS" --apply
```

- 自动填：全部材料的绝对路径和 SHA-256；标题取主报告的第一个一级标题，没有就用文件名并提示。
- 建议值，请核对：`project` 取报告所在文件夹名（`--project` 可指定），`source_key` 由项目名和文件名组成，
  `purpose` 默认 `own_research`（学习已公开案例用 `--purpose study`）。
- 不猜：评分、CWE、CVE/GHSA、分类、摘要、版本都留空；`init` 和登记预览会列出还缺什么。
- `--translation` 和 `--add 角色=路径` 可重复；`--output` 指定清单位置，已有文件不会被覆盖。
- `init` 只生成这一个文件，不需要工作区，不登记，也不修改报告。

清单各项的写法：

| 字段 | 写什么 |
| --- | --- |
| `project`、`title` | 文字，不能为空 |
| `purpose` | `own_research` 自己的研究，`study` 学习 |
| `source_key` | 以 `VA:` 开头，每份报告不同；登记后不可改 |
| `category`、`summary` | 分类和摘要，文字 |
| `cwe` | 例如 `["CWE-79"]` |
| `ratings` | 见下方示例；`version` 为 `2.0`、`3.0`、`3.1`、`4.0`；`attribution` 为 `reporter`（报告自评）、`reporter_alternative`（报告备选）、`vendor`（厂商）、`nvd`、`cna` |
| `assigned_identifiers` | 只写本案获配的 CVE/GHSA |
| `reference_cases` | 引用的历史案例，例如 `[{"identifier": "CVE-2020-0001", "source": {"line": 30}}]` |
| `reported_versions`、`learning_notes`、`missing_information`、`legacy_ids` | 文字列表，可留空 |
| `submission_status` 等状态字段 | 建议保持默认，登记后用 `va update` 改 |

```json
"ratings": [
  {
    "version": "3.1",
    "score": 5.4,
    "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
    "attribution": "reporter",
    "source": {"line": 12}
  }
]
```

`vector` 以 `CVSS:版本/` 开头。CVSS 2.0 例外，没有前缀，直接写 `AV:N/AC:L/Au:N/C:P/I:P/A:P`，
不带有些数据库加的括号。

`source` 只写 `line` 时指主报告的那一行，登记时自动补上路径和哈希；依据在别的文件里，就要写全
`type`、`path`、`sha256`。项目、标题、分类、摘要、CWE 和评分在登记后不能用 `va update` 改，请在登记前补好。

清单有错时，会逐条说明是哪个字段、错在哪、允许什么值。生成清单后又改了报告，登记会拒绝并给出
新旧两个哈希；核对改动后，在清单里把旧值全部替换成新值即可。大写哈希和带 BOM 的 JSON 可以直接使用。

## 五件套

1. 编号总账：`va list` 从实际元数据生成。
2. 案例卡：`case.md`，评分注明版本、向量和归属。
3. 材料索引：`materials.md`，原件路径与 SHA-256，不复制或执行附件。
4. 时间线：`timeline.md`，区分登记日、计划提交日与实际提交日。
5. 学习笔记：`learning.md`，记录已有结论与工程经验。

`metadata.yaml` 管结构化字段和 history；自有 CVE/GHSA 与历史参考编号分开存储。
`learning.md` 管后续手写笔记；`learning_notes` 保留为首次导入的初始内容。
`case.md`、`materials.md`、`timeline.md` 只是在登记时生成的快照，不是实时视图；
校验检查这些文档是否存在，不检查与 YAML 的同步。原报告是正文来源，JSON 是导入依据。
`submitted` 表示登记状态，`submission_basis` 标明用户口径还是平台回执，
`processing_status` 独立记录平台处理结果。按用户口径登记时仍保留回执待补说明。

## 登记以后：更新案例

两个命令默认只预览，加 `--apply` 才写入。写入后打印备份编号和对应的 `vulnarc restore` 命令，
可以逐字节还原。

```bash
WS="/absolute/path/to/private workspace"
# 报告改过：重新计算哈希，更新所有引用
vulnarc va update VA-2026-0001 --workspace "$WS"
vulnarc va update VA-2026-0001 --workspace "$WS" --apply
# 改状态、外部报告号、本案编号
vulnarc va update VA-2026-0001 --submission submitted --external-id 123456 --note "已通过平台表单提交" --date 2026-12-20 --workspace "$WS"
vulnarc va update VA-2026-0001 --status triaged --assign CVE-2026-12345 --workspace "$WS"
# 补翻译或回执，路径和哈希自动填
vulnarc va update VA-2026-0001 --add translation=报告.zh.md --workspace "$WS"
# 整个文件夹移动过：一次改好所有案例的路径
vulnarc va relink /旧位置/reports /新位置/reports --workspace "$WS"
```

- 原件改过时，`update` 会同时更新该文件的全部引用。预览列出每处引用的行号和该行**现在**的内容，
  因为行号可能已经错位；用 `--line 编号=新行号` 更正，编号是预览方括号里的数字。
  引用行号超出文件末尾时，必须先更正才能写入。
- 对案例的任何一次 `update` 都包含已变化的原件，所以改状态时也会一并接受改过的报告。
  输出会写明，请先看预览。原件缺失只警告，引用保持不变。
- `--submission submitted` 需要 `--note`。依据默认是用户口径（`user_instruction`），引用主报告；
  `--basis platform_receipt` 需要 `--evidence 回执文件`。`--basis` 加 `--evidence` 也可以给 `--status` 留依据。
- `--assign`、`--unassign` 只接受本案的 CVE/GHSA；已登记为参考案例的编号不能改成本案编号。
- 只写 `--note` 会记录一条事件。`--date` 只有日期时按原样保存，不补具体时间。
- `relink` 只处理与登记哈希完全一致的文件，其余在 stderr 列出、保持不动；一个都没处理时退出码为 1。
  不影响 RPT 报告。
- `case.md`、`materials.md`、`timeline.md` 仍是登记时的快照，最新状态看 `va show`。

## 登记以后：查找案例

```bash
WS="/absolute/path/to/private workspace"
vulnarc va list --workspace "$WS"
vulnarc va list --project example --submission submitted --status triaged --workspace "$WS"
vulnarc va list --keyword xss --keyword CWE-79 --workspace "$WS"
```

- 每行是编号、提交状态、平台处理状态、评分、项目、标题。评分取报告自评，没有就取登记的第一条，
  并注明版本和归属；`+1` 表示另外还登记了一条。
- `--project` 匹配项目名的一部分。`--keyword`（`-k`）在编号、项目、标题、分类、摘要、CWE、本案编号、
  外部报告号、原编号里找，重复使用时须全部符合。都不分大小写。不搜索报告正文，也不搜索引用的参考案例。
- `--submission` 可选 `unknown`、`not_submitted`、`submitted`、`withdrawn`；`--status` 可选 `unknown`、
  `pending_review`、`triaged`、`accepted`、`duplicate`、`informative`、`rejected`、`resolved`。
- 某个 `metadata.yaml` 损坏时，其余案例照常列出，坏文件的路径写到 stderr，退出码为 1。
  工作区不存在时直接报错，不会当成空库。

## 登记以后：阅读正文与查找材料

```bash
WS="/absolute/path/to/private workspace"
vulnarc va show VA-2026-0001 --workspace "$WS"
vulnarc va read VA-2026-0001 --workspace "$WS"
vulnarc va read VA-2026-0001 --report translation --workspace "$WS"
vulnarc va materials VA-2026-0001 --workspace "$WS"
# 存在多份翻译时，使用材料清单给出的当前序号：
vulnarc va read VA-2026-0001 --report translation --material 2 --workspace "$WS"
# PoC、回执等其他文本材料，只写序号就能打开：
vulnarc va read VA-2026-0001 --material 3 --workspace "$WS"
```

- `show` 只读元数据：编号、标题、来源、分类、CWE、本案 CVE/GHSA、外部报告号、摘要、待补信息、
  评分归属、登记/处理状态、材料数量、`learning.md` 路径与操作命令。
  命令包含当前实际工作区，并引用空格路径。材料明确标为**未校验**；缺失附件不阻止概览。
  登记成功回执仍保留完整核对语义，两者不混用。
- `read` 缺省选择已登记的 `primary_report`；`--report translation` 选择已登记翻译，
  不按文件名猜测，也不自动翻译。对应角色存在多份时必须加 `--material N`。
  N 是 `materials` 当前从 1 开始的序号，不是持久 ID；只写 `--material N` 可打开主报告或其他角色的材料；
  翻译仍须加 `--report translation`。越界，或与写明的 `--report` 角色不一致，返回参数错误。
- 管道或 `--raw` 模式的完整 UTF-8 正文走 stdout，不截断、不额外添加末尾换行；编号、角色、原件路径及
  SHA-256 核对结果走 stderr。BOM 按编码标记处理；终端和双向文本控制字符可见化，
  正常 Markdown 换行、制表符保留。哈希针对原始字节，显示的正是这一次核对的字节。
- 所选报告原件缺失、路径非绝对、哈希缺失/变化或读取失败时，不输出正文；无关附件
  损坏不阻断另一份正常报告。二进制（含 NUL）、非文本格式或非 UTF-8 给出类型问题和原件位置。
- `materials` 逐项列出序号、角色、标签、原件路径和真实校验结果；单项失败仍显示完整清单。
  哈希通过只表示原件字节一致，不表示它可作为文本阅读，也不表示漏洞已复验。
- 三个命令不改档案、快照、手写笔记，不创建锁、缓存或历史事件；不执行代码/HTML/链接，
  不打开浏览器、不解包、不调用 pager、不联网。PDF、Word、图片先从材料列表找到原件。

### 终端阅读版面

终端内自动把 Markdown 排版到正文边框中；编号、原件与校验状态在独立信息栏（stderr）。
标题、粗体、列表、引用、表格和代码块正常显示；长表格单元格与代码行自动折行，不用省略号
吞掉内容。默认按当前终端宽度排版，两侧各留 2 列，不再固定最多 100 列。
`--width 90` 可指定较窄的阅读宽度（40–200），并在窗口内居中；窄窗口仍自动缩小。
段落之间多留一行，章节标题前增加留白，信息栏与正文之间空一行；代码块、表格数据行、
紧凑列表内部保持原有结构，不逐行插空白。调整窗口后重新运行，会使用新的终端尺寸。

排版不丢内容，Markdown 本来不显示或显示不下的部分按原文列出：

- HTML 标签、注释、`<!DOCTYPE …>` 和 `<token>` 这类占位符原样显示，不解释、不执行；
  `.html`/`.htm` 报告整份按源码显示。
- PoC、回执等其他角色的材料按原文显示；文件是 `.md`、`.markdown` 时才按 Markdown 排版。
- `[1]: https://…` 这类链接定义原样保留；图片显示为“说明 (路径)”；链接和图片的标题一并显示。
- 表格某行的单元格多于表头，或列数多到当前宽度放不下时，整张表按原文代码块显示。
- 代码块首行不是语言名时（例如把请求行写在 ```` ``` ```` 后面），该行显示在代码块上方。
- 列表或引用嵌套过深时，整份报告按原文显示，正文标题会注明。
- 内嵌的 base64 图片只显示类型和字符数，并注明完整内容用 `--raw`。

顶部信息栏会注明“这是排版视图；完整原文用 --raw”。

```bash
vulnarc va read VA-2026-0001 --pretty --workspace "$WS"
vulnarc va read VA-2026-0001 --pretty --width 90 --workspace "$WS"
vulnarc va read VA-2026-0001 --report translation --workspace "$WS"
vulnarc va read VA-2026-0001 --raw --workspace "$WS"
```

顶部显示当前报告与切换参数；中文报告若已登记为 `translation`，使用 `--report translation`
切换，使用 `--report primary` 返回主报告。顶部是命令提示，不是点击按钮；不猜测语言、
不生成翻译。`--pretty` 强制排版，`--raw` 强制原文，两者互斥。重定向/管道缺省仍为原文，
信息继续走 stderr；不生成额外报告副本。
日常阅读只执行所需的一条命令；避免整组执行后用 `--raw` 把排版视图覆盖。交互 zsh 中可
复制不带 `#` 注释的命令，不需要为阅读功能修改全局 shell 配置。链接保持文本，关闭终端超链接；不调用 pager 或浏览器。
排版直接依赖 Rich 和它使用的 markdown-it-py；Rich 须为 14.1 或更新，更早的版本会裁掉长代码行的末尾。

退出码：成功为 0；案例不存在、元数据异常、原件或文本读取异常为 1；未知选项、非法材料
序号、角色冲突、多候选待选择为 2。材料清单有一项错误则返回 1，但清单仍完整。
`show` 成功不是完整性结论；`check` 继续严格检查全库原件、引用行号和快照文件存在性。

## 当前边界与后续升级

- 当前支持从报告生成清单草稿、人工审阅后的 JSON 导入、编号、筛选、概览、完整正文阅读、材料列表与哈希校验、登记后更新与重新关联；还没有交互向导。
- 当前链接原始材料的绝对路径。编辑原件后用 `va update`，移动后用 `va relink`，两者都留记录。
- 不上传外部平台，不运行报告命令，不联网查验漏洞。
- 笔记编辑命令、统一实时时间线、交互登记、正文全文检索与网页均尚未实现。
- 正式仓库已整合 VA；日期交付目录仅作历史与回退材料，不继续开发。
- 代码回滚与资料撤销分开处理。封存资料时保留 VA 编号与流水，不回收编号。
