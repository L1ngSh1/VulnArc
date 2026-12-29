# 第一份登记清单 / A minimal intake

这个示例用一份虚构报告走完“生成清单 → 预览 → 登记”，不需要真实漏洞报告，也不用手写哈希和路径。
先按[安装说明](installation.md)准备 `vulnarc`，在同一个 shell 中逐步执行。

This walkthrough takes a fictional report from draft to registration in a temporary directory,
without typing a hash or path. It does not use your real archive. Keep the directory for as long as
you want to read this demo: the archive links the original report rather than copying it.

## 1. 生成报告和清单 / Create the report and draft the intake

```bash
DEMO="$(mktemp -d "${TMPDIR:-/tmp}/vulnarc-demo.XXXXXX")"
WS="$DEMO/workspace"
printf '# Example report\n\nFictional material for learning the archive workflow.\n' > "$DEMO/example.md"
vulnarc va init "$DEMO/example.md" --project example-project --purpose study --output "$DEMO/intake.json"
```

`va init` 填好了路径、SHA-256 和标题，并列出还缺什么。它不猜评分、CWE 或外部编号；有可靠来源时
再填写。`purpose: study` 表示学习归档。`source_key` 用于来源识别，必须以 `VA:` 开头。

`va init` fills in the path, SHA-256 and title, and lists what is missing. It does not invent ratings,
CWE or external identifiers.

## 2. 审阅 → 预览 → 确认 / Review, preview, apply

先打开 `$DEMO/intake.json`，确认材料与目的，可以补上 `category` 和 `summary`。预览不会创建工作区或分配编号：

```bash
vulnarc va register "$DEMO/intake.json" --workspace "$WS"
```

确认预览后再执行这条写入命令。它只写入临时示例工作区：

```bash
vulnarc va register "$DEMO/intake.json" --workspace "$WS" --apply
```

从回执复制实际分配的 ID。下方编号是示例，不保证与运行时年份一致：

```bash
vulnarc va list --workspace "$WS"
vulnarc va show VA-2026-0001 --workspace "$WS"
vulnarc va read VA-2026-0001 --workspace "$WS"
vulnarc va materials VA-2026-0001 --workspace "$WS"
vulnarc va check --workspace "$WS"
```

The sample has no translation; only request one after registering translation material.
VA IDs follow the registration year. Substitute the ID from your receipt in the commands above.

## 3. 换成真实报告前 / Before using a real report

把私有工作区放到公开代码仓库之外，对真实报告运行 `va init`，再核对清单与已有报告中的事实。
主报告用 `primary_report`，已登记翻译用 `translation`。获配 CVE/GHSA 与历史参考案例分别登记，
不因学习了一个 CVE 就声称它是自己的获配编号。评分要注明版本、向量、归属与证据来源。

临时目录被系统清理或手动删除后，示例档案也会失效；真实资料应使用稳定位置。
各字段的写法、评分示例和后续阅读见 [VA 中文指南](docs-zh/va-quickstart.md) /
[VA guide](va-quickstart.md)。
