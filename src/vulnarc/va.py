"""Local case registration from a reviewed manifest; never executes report contents."""

import shlex
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated
from zoneinfo import ZoneInfo

import typer
import yaml
from pydantic import ValidationError

from .display import pretty_enabled, render_report
from .history import event, now
from .intake import draft_case, open_fields, read_intake, source_problems, write_draft
from .maintain import Basis, OptionError, parse_pair, plan_relink, plan_update, store
from .materials import verify_case_materials as verify_materials
from .messages import validation_problems
from .models import CaseDetails, ProcessingStatus, SubmissionStatus, VACase
from .reading import (
    MaterialError,
    ReportKind,
    SelectionError,
    command_line,
    inspect_material,
    load_case,
    main_rating,
    overview_lines,
    report_kind,
    report_text,
    select_report,
    visible_text,
)
from .storage import (
    PRIVATE_CASES,
    RECORD_ERRORS,
    contained,
    create_record,
    error_reason,
    load_all,
    load_records,
    load_yaml,
    metadata_files,
    next_va_number,
    require_workspace,
    unusable_cases,
    validate_workspace,
)

va_app = typer.Typer(
    help="VA 案例档案：登记、概览、正文、材料、总账。仅处理本地材料。",
    no_args_is_help=True,
)
Workspace = Annotated[Path, typer.Option("--workspace", "-w", help="私有案例工作区")]
WARNING_LIMIT = 10
ATTRIBUTIONS = {
    "reporter": "报告自评",
    "reporter_alternative": "报告备选",
    "vendor": "厂商",
    "nvd": "NVD",
    "cna": "CNA",
}


def local_year() -> str:
    return str(datetime.now(ZoneInfo("Asia/Shanghai")).year)


def link(path: str, label: str) -> str:
    return f"[{label}](<{path}>)"


def render_documents(data: dict) -> dict[str, str]:
    record = VACase.model_validate(data)
    verify_materials(record)
    ratings = (
        "\n".join(
            f"- CVSS {r.version} **{r.score:g}**（{r.attribution}，既有报告转录）"
            f"；`{r.vector}`；{link(r.source.path, '依据')}:{r.source.line}"
            for r in record.ratings
        )
        or "- 尚未登记评分。"
    )
    references = (
        "\n".join(f"- {r.identifier}：参考案例，不是本案获配编号。" for r in record.reference_cases)
        or "- 无参考编号。"
    )
    case = (
        f"""# {record.id} · {record.title}

> 本地案例登记；不是 CVE 分配或厂商接受证明。技术内容来自既有文档，本次未复验。

## 案例身份
- 项目：{record.project}
- 用途：{record.purpose}
- 原编号：{", ".join(record.legacy_ids)}
- 分类：{record.category}
- CWE：{", ".join(record.cwe) or "待补"}
- 建档时间：{record.created_at.isoformat()}（不等于提交时间）

## 摘要
{record.summary}

## 严重度（保留归属，不重新计算）
{ratings}

## 本案外部编号
{", ".join(record.assigned_identifiers) or "尚未登记本案 CVE/GHSA 等编号。"}

## 参考案例
{references}

## 原报告的版本主张（仅转录）
"""
        + "\n".join("- " + v for v in record.reported_versions)
        + f"""

## 投稿信息
- 计划渠道：{record.planned_channel or "待补"}
- 计划提交日：{record.planned_submission_date_raw or "待补"}
- 登记提交状态：{record.submission_status.value}
- 状态依据：{record.submission_basis}；{record.submission_note or "待补"}
- 平台处理状态：{record.processing_status.value}
- 外部报告号：{record.external_report_id or "待补"}

## 待补信息
"""
        + "\n".join("- " + m for m in record.missing_information)
        + "\n"
    )
    materials = (
        f"# {record.id} · 报告与材料索引\n\n原件只引用和校验哈希，不搬迁、不执行、不解包。\n\n"
    )
    for ref in record.materials:
        materials += (
            f"- **{ref.role}** · {link(ref.path, ref.label)}\n  - SHA-256：`{ref.sha256}`\n"
        )
    timeline = f"# {record.id} · 登记时间线\n\n"
    timeline += f"- {record.created_at.isoformat()}：首次本地归档成功，未向外部平台发送。\n"
    timeline += "\n## 历史材料依据（不是新的验证事件）\n"
    for proof in record.evidence:
        timeline += (
            f"- {proof.date_raw or '源日期待补'}：{proof.note or '材料依据'}；"
            f"{link(proof.path, '原文')}:{proof.line or 1}\n"
        )
    timeline += "\n后续平台反馈按新事件登记；计划提交日不计作实际提交日。\n"
    learning = f"# {record.id} · 学习与经验\n\n仅归纳既有报告与本次归档工程，不增加利用步骤。\n\n"
    learning += "\n".join("- " + n for n in record.learning_notes) + "\n"
    learning += "\n## 学习状态\n已整理现有报告；本次未运行复现、未重新验证修复。\n"
    return {
        "case.md": case,
        "materials.md": materials,
        "timeline.md": timeline,
        "learning.md": learning,
    }


@dataclass
class Registration:
    details: CaseDetails
    fingerprint: str
    existing: tuple[VACase, Path] | None = None
    warnings: list[str] = field(default_factory=list)


def new_case_data(details: CaseDetails, fingerprint: str) -> dict:
    stamp = now()
    return details.model_dump(mode="json") | {
        "id": None,
        "kind": "va_case",
        "schema_version": 1,
        "created_at": stamp,
        "updated_at": stamp,
        "intake_sha256": fingerprint,
        "history": [event("case_registered", {}, note="本地材料归档，未对外提交")],
    }


def plan_registration(workspace: Path, intake: Path) -> Registration:
    """Every check of a real registration, without writing; other cases only add warnings."""
    details, fingerprint = read_intake(intake)
    if workspace.exists():
        require_workspace(workspace)
    problems = unusable_cases(workspace)
    if problems:
        raise ValueError(
            "以下案例记录无法解析，无法确认编号和来源是否重复，请先修复：\n" + "\n".join(problems)
        )
    plan = Registration(details, fingerprint)
    for path, data in load_all(workspace)[0]:
        if data.get("source_key") != details.source_key:
            continue
        found = data.get("id")
        if data.get("kind") != "va_case" or data.get("intake_sha256") != fingerprint:
            raise ValueError(
                f"source already registered with different data; no overwrite。"
                f"来源 {details.source_key} 已登记为 {found}；"
                f"修改已登记案例请用 va update {found}；"
                "如果这是另一份报告，请把清单的 source_key 改成不同的值"
            )
        record = VACase.model_validate(data)
        try:
            verify_materials(record)
        except (ValueError, OSError) as exc:
            raise ValueError(
                f"{exc}\n该清单已登记为 {found}：原件改过请用 va update {found}，"
                "移动过请用 va relink"
            ) from exc
        for name in render_documents(data):
            if not (path.parent / name).is_file():
                raise ValueError(f"existing case is incomplete: {name}")
        plan.existing = record, path.parent
        break
    if plan.existing is None:
        problems = source_problems(details)
        if problems:
            raise ValueError("\n".join(problems))
        root, year = workspace.resolve(), local_year()
        number = next_va_number(root, year)[2]
        candidate = new_case_data(details, fingerprint) | {"id": f"VA-{year}-{number:04d}"}
        contained(root, root.joinpath(*PRIVATE_CASES, candidate["id"]))
        render_documents(candidate)
    plan.warnings = validate_workspace(workspace)
    return plan


def apply_registration(workspace: Path, plan: Registration) -> tuple[VACase, Path, bool]:
    if plan.existing:
        return *plan.existing, False
    path = create_record(
        workspace,
        "/".join(PRIVATE_CASES),
        new_case_data(plan.details, plan.fingerprint),
        {},
        prefix="VA",
        target=local_year(),
        body_factory=render_documents,
    )
    # Reopen persisted data/documents before emitting any allocation success message.
    record = VACase.model_validate(load_yaml(path / "metadata.yaml"))
    verify_materials(record)
    for name in render_documents(record.model_dump(mode="json")):
        if not (path / name).is_file():
            raise ValueError(f"incomplete persisted case: {name}")
    return record, path, True


def register_case(workspace: Path, intake: Path) -> tuple[VACase, Path, bool]:
    return apply_registration(workspace, plan_registration(workspace, intake))


def display_width(text: str) -> int:
    return sum(
        0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1
        for c in text
    )


def receipt(workspace: Path, record: VACase, path: Path, created: bool) -> None:
    caption = "已为您分配好 VA 编号" if created else "已找到原档案 · 未重复分配"
    main = main_rating(record)
    rating = "CVSS · 待补"
    if main:
        rating = f"CVSS {main.version} · {main.score:g} · {ATTRIBUTIONS[main.attribution]}"
    status = {
        "unknown": "外部提交待确认",
        "not_submitted": "尚未对外提交",
        "submitted": "已有外部提交记录",
        "withdrawn": "已撤回",
    }[record.submission_status.value]
    if (
        record.submission_status.value == "submitted"
        and record.submission_basis == "user_instruction"
    ):
        status = "已提交（按用户口径；平台回执待补）"
    rows = [
        "V U L N A R C",
        "",
        caption,
        "",
        record.id,
        "",
        f"项目  {record.project}",
        f"分类  {record.category}",
        f"弱点  {', '.join(record.cwe) or '待补'}",
        rating,
        f"材料  {len(record.materials)} 份 · SHA-256 已核对",
        status,
        "",
        "本地归档完成 · 本次未向外部平台发送",
    ]
    rows = [visible_text(row) for row in rows]
    width = max(54, max(map(display_width, rows)) + 4)
    typer.echo("╭" + "─" * width + "╮")
    for row in rows:
        space = width - display_width(row)
        typer.echo("│" + " " * (space // 2) + row + " " * (space - space // 2) + "│")
    typer.echo("╰" + "─" * width + "╯")
    typer.echo(f"案例：{visible_text(str(path / 'case.md'))}")
    typer.echo(f"查看：{command_line(workspace, 'va', 'show', record.id)}")


def warn(messages: list[str], title: str = "", limit: int | None = WARNING_LIMIT) -> None:
    """Problems outside the current request: always visible, never on stdout."""
    if messages and title:
        typer.echo(f"警告：{title}：", err=True)
    for message in messages[:limit]:
        typer.echo(f"{'  ' if title else '警告：'}{visible_text(message)}", err=True)
    if limit and len(messages) > limit:
        typer.echo(f"  另有 {len(messages) - limit} 条，运行 va check 查看全部", err=True)


def problem_text(exc: Exception) -> str:
    return error_reason(exc) if isinstance(exc, ValidationError) else str(exc)


def fail(title: str, exc: Exception) -> None:
    if isinstance(exc, ValidationError):
        lines = validation_problems(exc)
    elif isinstance(exc, yaml.YAMLError):
        lines = [error_reason(exc)]
    else:
        lines = str(exc).split("\n")
    lines = [visible_text(line) for line in lines]
    typer.echo(f"{title}：" + ("\n  " if len(lines) > 1 else "") + "\n  ".join(lines), err=True)
    raise typer.Exit(2 if isinstance(exc, OptionError) else 1) from exc


class Purpose(StrEnum):
    OWN = "own_research"
    STUDY = "study"


def echo_open_fields(details: CaseDetails) -> None:
    missing = open_fields(details)
    if missing:
        typer.echo("还缺（没有依据的留空，不要猜；除 CVE/GHSA 外，登记后不能再补）：")
        for text in missing:
            typer.echo(f"  - {text}")


@va_app.command("init")
def init(
    report: Annotated[Path, typer.Argument(metavar="主报告", help="已有的报告文件，例如 报告.md")],
    translation: Annotated[
        list[Path] | None, typer.Option("--translation", help="翻译文件，可重复")
    ] = None,
    add: Annotated[
        list[str] | None,
        typer.Option(metavar="角色=路径", help="其他材料，例如 poc=poc.py，可重复"),
    ] = None,
    project: Annotated[str | None, typer.Option(help="项目名；默认取报告所在文件夹名")] = None,
    purpose: Annotated[
        Purpose, typer.Option(help="own_research 自己的研究；study 学习已公开的案例")
    ] = Purpose.OWN,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="清单位置；默认是当前文件夹的 <报告名>.intake.json"),
    ] = None,
):
    """从报告生成登记清单草稿：自动填路径、哈希和标题。不登记，不覆盖已有文件。"""
    try:
        additions = [("translation", path) for path in translation or []]
        for value in add or []:
            role, name = parse_pair(value, "--add", "角色=路径（例如 poc=poc.py）")
            additions.append((role, Path(name)))
        draft = draft_case(report, additions, project=project, purpose=purpose.value)
        path = write_draft(output or Path(f"{report.stem}.intake.json"), draft.details)
    except RECORD_ERRORS as exc:
        fail("清单未生成", exc)
    warn(draft.warnings)
    details = draft.details
    typer.echo(f"已生成清单草稿：{visible_text(str(path))}")
    typer.echo(f"项目：{visible_text(details.project)}{'' if project else '（建议值）'}")
    typer.echo(f"标题：{visible_text(details.title)}")
    typer.echo(f"用途：{details.purpose}")
    typer.echo(f"来源标识：{visible_text(details.source_key)}（建议值）")
    typer.echo(f"材料：{len(details.materials)} 份，路径和 SHA-256 已填")
    for ref in details.materials:
        typer.echo(f"  - {visible_text(ref.role)} · {visible_text(ref.path)}")
    echo_open_fields(details)
    command = shlex.join(["vulnarc", "va", "register", str(path), "--workspace"])
    typer.echo("请打开清单核对并补全，项目、标题和来源标识登记后也不能再改。然后预览：")
    typer.echo(f"  {visible_text(command)} 私有工作区路径")


@va_app.command("register")
def register(
    intake: Path,
    workspace: Workspace,
    apply: Annotated[bool, typer.Option("--apply", help="确认本地登记")] = False,
):
    """导入已经人工整理的案例清单。默认只预览，--apply 才保存与分配编号。"""
    try:
        plan = plan_registration(workspace, intake)
        warn(plan.warnings, "其他记录有问题，不影响本次登记")
        if apply:
            record, path, created = apply_registration(workspace, plan)
            receipt(workspace, record, path, created)
            return
    except (*RECORD_ERRORS, KeyError) as exc:
        fail("登记未完成", exc)
    if plan.existing:
        record_id = plan.existing[0].id
        typer.echo(f"登记预览 · 该清单已登记为 {record_id} · --apply 会返回原编号，不写入")
        return
    details = plan.details
    typer.echo("登记预览 · 尚未分配编号 · 零工作区写入")
    if not workspace.exists():
        target = visible_text(str(workspace.resolve()))
        typer.echo(f"工作区不存在，--apply 会新建；路径写错了请先更正：{target}")
    typer.echo(f"项目：{visible_text(details.project)}\n标题：{visible_text(details.title)}")
    for r in details.ratings:
        place = f"第 {r.source.line} 行" if r.source.line else "未注明行号"
        typer.echo(
            f"评分：CVSS {r.version} · {r.score:g} · {r.attribution}"
            f" · 依据 {visible_text(r.source.path)} {place}"
        )
    typer.echo(f"材料：{len(details.materials)} 份")
    echo_open_fields(details)
    typer.echo("本地确认登记请添加 --apply")


@va_app.command("update")
def update(
    record_id: str,
    workspace: Workspace,
    submission: Annotated[SubmissionStatus | None, typer.Option(help="提交状态")] = None,
    basis: Annotated[
        Basis | None, typer.Option(help="依据类型；登记 submitted 时默认为用户口径")
    ] = None,
    status: Annotated[ProcessingStatus | None, typer.Option(help="平台处理状态")] = None,
    external_id: Annotated[str | None, typer.Option(help="平台的外部报告号")] = None,
    assign: Annotated[
        list[str] | None, typer.Option(help="增加本案获配的 CVE/GHSA，可重复")
    ] = None,
    unassign: Annotated[list[str] | None, typer.Option(help="移除登记错的本案编号")] = None,
    add: Annotated[
        list[str] | None,
        typer.Option(metavar="角色=路径", help="追加材料，例如 translation=报告.zh.md，可重复"),
    ] = None,
    evidence: Annotated[Path | None, typer.Option(help="依据文件，例如平台回执")] = None,
    line: Annotated[
        list[str] | None,
        typer.Option(metavar="编号=行号", help="按预览里的编号更正引用行号，可重复"),
    ] = None,
    note: Annotated[str | None, typer.Option(help="本次更新的备注")] = None,
    date: Annotated[str | None, typer.Option(help="事件实际发生的日期，例如 2026-12-20")] = None,
    apply: Annotated[bool, typer.Option("--apply", help="确认写入")] = False,
):
    """更新已登记案例；原件改过时重新计算哈希并更新全部引用。默认只预览。"""
    backup = None
    try:
        plan = plan_update(
            workspace, record_id, submission=submission, basis=basis, status=status,
            external_id=external_id, assign=assign, unassign=unassign, add=add,
            evidence=evidence, lines=line, note=note, date=date,
        )
        if apply:
            backup = store(workspace, plan)
    except RECORD_ERRORS as exc:
        fail("更新未完成", exc)
    warn(plan.warnings)
    typer.echo(f"{'已更新' if apply else '更新预览 · 零工作区写入'} · {record_id}")
    for text in plan.report:
        typer.echo(visible_text(text))
    if backup:
        typer.echo(f"备份：{backup}")
        typer.echo(f"撤销：{command_line(workspace, 'restore', backup)}")
    else:
        typer.echo("确认写入请添加 --apply")


@va_app.command("relink")
def relink(
    old: Annotated[Path, typer.Argument(metavar="旧前缀", help="原来的文件夹或文件")],
    new: Annotated[Path, typer.Argument(metavar="新前缀", help="现在的文件夹或文件")],
    workspace: Workspace,
    apply: Annotated[bool, typer.Option("--apply", help="确认写入")] = False,
):
    """原件移动后跨案例批量改路径；只处理哈希完全一致的文件。默认只预览。"""
    try:
        plan = plan_relink(workspace, old, new)
    except RECORD_ERRORS as exc:
        fail("重新关联未完成", exc)
    warn(plan.unreadable, "以下记录无法解析，已跳过")
    warn(plan.skipped, "以下文件保持原路径", limit=None)
    if not plan.cases:
        fail("重新关联未完成", ValueError("没有可以重新关联的文件"))
    typer.echo("重新关联" if apply else "重新关联预览 · 零工作区写入")
    failed = 0
    for case in plan.cases:
        typer.echo(f"{case.record_id} · {len(case.report)} 个文件")
        for text in case.report:
            typer.echo(f"  {visible_text(text)}")
        if not apply:
            continue
        try:
            backup = store(workspace, case)
        except RECORD_ERRORS as exc:
            failed += 1
            typer.echo(f"{case.record_id} 未写入：{visible_text(error_reason(exc))}", err=True)
        else:
            typer.echo(f"  备份：{backup}")
    if not apply:
        typer.echo("确认写入请添加 --apply")
        return
    typer.echo(f"已写入 {len(plan.cases) - failed} 个案例，每个案例可单独撤销："
               f"{command_line(workspace, 'restore', '备份编号')}")
    if failed:
        raise typer.Exit(1)


@va_app.command("show")
def show(record_id: str, workspace: Workspace):
    """显示未核对原件的案例概览与阅读入口，不改动档案。"""
    try:
        path, record = load_case(workspace, record_id)
        for line in overview_lines(record, path, workspace):
            typer.echo(line)
    except (ValueError, OSError, yaml.YAMLError) as exc:
        typer.echo(f"查阅未完成：{visible_text(problem_text(exc))}", err=True)
        raise typer.Exit(1) from exc


@va_app.command("read")
def read_report(
    record_id: str,
    workspace: Workspace,
    report: Annotated[ReportKind | None, typer.Option(
        "--report", help="主报告或已登记翻译；默认 primary",
    )] = None,
    material: Annotated[int | None, typer.Option(
        "--material", min=1, help="材料清单当前序号；单独使用可打开 PoC、回执等其他文本材料",
    )] = None,
    pretty: Annotated[bool, typer.Option("--pretty", help="强制 Markdown 边框排版")] = False,
    raw: Annotated[bool, typer.Option("--raw", help="只输出原始正文，不排版")] = False,
    width: Annotated[int | None, typer.Option(
        "--width", min=40, max=200, help="指定阅读宽度；默认跟随终端宽度并居中",
    )] = None,
):
    """终端内排版 Markdown，重定向时输出原文；只核对所选材料。"""
    if pretty and raw:
        typer.echo("选项冲突：--pretty 与 --raw 只能选择一个", err=True)
        raise typer.Exit(2)
    try:
        _, record = load_case(workspace, record_id)
        ref = select_report(record, report, material)
        text = report_text(ref)
    except SelectionError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    except (ValueError, OSError, yaml.YAMLError) as exc:
        typer.echo(f"阅读未完成：{visible_text(problem_text(exc))}", err=True)
        if isinstance(exc, MaterialError):
            typer.echo(
                f"原件改过：核对后运行 va update {record_id}；移动过：运行 va relink 旧位置 新位置",
                err=True,
            )
        raise typer.Exit(1) from exc
    if pretty_enabled(pretty=pretty, raw=raw):
        render_report(record, ref, report_kind(ref), text, width=width)
    else:
        typer.echo(f"{record.id} · {visible_text(ref.role)} · SHA-256 已核对", err=True)
        typer.echo(f"原件：{visible_text(ref.path)}", err=True)
        typer.echo(text, nl=False)


@va_app.command("materials")
def list_materials(record_id: str, workspace: Workspace):
    """完整列出材料、原件路径与逐项校验状态；单项错误不阻断清单。"""
    try:
        _, record = load_case(workspace, record_id)
    except (ValueError, OSError, yaml.YAMLError) as exc:
        typer.echo(f"材料查询未完成：{visible_text(problem_text(exc))}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"{record.id} · 材料 {len(record.materials)} 份（当前序号，从 1 开始）")
    failed = False
    for number, ref in enumerate(record.materials, 1):
        _, error = inspect_material(ref)
        failed |= error is not None
        typer.echo(f"{number}. {visible_text(ref.role)} · {visible_text(ref.label)}")
        typer.echo(f"   原件：{visible_text(ref.path)}")
        typer.echo(f"   校验：{error or 'SHA-256 已核对'}")
    other = next((i for i, ref in enumerate(record.materials, 1) if not report_kind(ref)), None)
    if other:
        command = command_line(workspace, "va", "read", record.id, "--material", str(other))
        typer.echo(f"按序号阅读其他文本材料：{command}", err=True)
    if failed:
        raise typer.Exit(1)


def rating_text(record: VACase) -> str:
    main, others = main_rating(record), len(record.ratings) - 1
    if main is None:
        return "待补"
    return f"{main.score:g} ({main.version} {main.attribution})" + (f" +{others}" if others else "")


def matches(record: VACase, keywords: list[str]) -> bool:
    """Reference cases are left out: citing a CVE does not make it this case's identifier."""
    text = "\n".join([
        record.id, record.project, record.title, record.category, record.summary,
        record.external_report_id or "", *record.cwe, *record.assigned_identifiers,
        *record.legacy_ids,
    ]).casefold()
    return all(keyword.casefold() in text for keyword in keywords)


@va_app.command("list")
def list_cases(
    workspace: Workspace,
    project: Annotated[str | None, typer.Option(help="项目名包含这段文字，不分大小写")] = None,
    submission: Annotated[SubmissionStatus | None, typer.Option(help="提交状态")] = None,
    status: Annotated[ProcessingStatus | None, typer.Option(help="平台处理状态")] = None,
    keyword: Annotated[list[str] | None, typer.Option(
        "--keyword", "-k",
        help="在编号、项目、标题、分类、摘要、CWE、本案编号、外部报告号中查找；重复则须全部符合",
    )] = None,
):
    """编号总账由真实元数据生成，避免额外索引与档案不同步；不搜索报告正文。"""
    try:
        records, damaged = load_records(workspace, "va_case")
    except ValueError as exc:
        fail("总账未生成", exc)
    selected = [
        record for record in records
        if (not project or project.casefold() in record.project.casefold())
        and (submission is None or record.submission_status == submission)
        and (status is None or record.processing_status == status)
        and matches(record, keyword or [])
    ]
    rows = [("编号", "提交状态", "平台处理", "评分", "项目", "标题")] + [
        (record.id, record.submission_status.value, record.processing_status.value,
         rating_text(record), visible_text(record.project), visible_text(record.title))
        for record in selected
    ]
    widths = [max(map(display_width, column)) for column in zip(*rows, strict=True)]
    for row in rows if selected else []:
        cells = [text + " " * (width - display_width(text))
                 for text, width in zip(row, widths, strict=True)]
        typer.echo("  ".join(cells).rstrip())
    filtered = project or submission or status or keyword
    typer.echo(
        (f"符合条件 {len(selected)} 份，" if filtered else "")
        + f"共 {len(records)} 份 VA 案例；编号不代表厂商确认或 CVE 分配。"
    )
    warn(damaged, "以下记录有问题，未列出", limit=None)
    if damaged:
        raise typer.Exit(1)


@va_app.command("check")
def check(workspace: Workspace):
    """校验档案结构、材料哈希与引用；不执行报告中的命令。"""
    try:
        require_workspace(workspace)
    except ValueError as exc:
        fail("校验未完成", exc)
    errors = validate_workspace(workspace)
    if errors:
        for error in errors:
            typer.echo(visible_text(error), err=True)
        raise typer.Exit(1)
    typer.echo(f"档案校验通过：{len(metadata_files(workspace))} 条记录。")
