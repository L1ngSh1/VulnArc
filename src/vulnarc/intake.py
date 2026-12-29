"""Registration manifests: drafted from a report, then read back with readable errors."""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from markdown_it import MarkdownIt

from .maintain import OptionError, describe_file
from .materials import read_material
from .models import CaseDetails, CaseMaterial
from .reading import report_text
from .storage import digest

INTAKE_SCHEMA = "vulnarc-case-intake-v1"
REPORT_EVIDENCE = "existing_report"
UNNAMED_PROJECT = "未命名项目"
# Folder and file names that say nothing about the project or the report.
GENERIC_FOLDERS = frozenset(
    "report reports doc docs document documents desktop downloads finding findings submission "
    "submissions evidence output outputs draft drafts final archive tmp temp zh en".split()
)
GENERIC_REPORTS = frozenset(
    "report readme index main primary advisory finding submission final draft".split()
)
RATING_EXAMPLE = (
    '{"version": "3.1", "score": 8.8, "vector": "CVSS:3.1/…", "attribution": "reporter", '
    '"source": {"line": 12}}'
)
# Reported when empty; a draft never guesses them from the report body.
OPEN_FIELDS = {
    "category": "分类 category",
    "summary": "摘要 summary",
    "cwe": '弱点编号 CWE，字段 cwe，例如 ["CWE-79"]',
    "ratings": f"评分 ratings，例如 [{RATING_EXAMPLE}]，line 是主报告里的行号",
    "reported_versions": "报告所述版本 reported_versions",
    "assigned_identifiers": "本案 CVE/GHSA assigned_identifiers，登记后可用 va update --assign 补",
}


@dataclass
class Draft:
    details: CaseDetails
    warnings: list[str] = field(default_factory=list)


# --- drafting --------------------------------------------------------------------------------


def first_heading(text: str) -> str | None:
    """Plain text of the first non-empty level-one heading outside quotes, lists and code."""
    tokens = MarkdownIt("commonmark").parse(text)
    for token, inline in zip(tokens, tokens[1:], strict=False):
        if token.type != "heading_open" or token.tag != "h1" or token.level:
            continue
        title = "".join(
            " " if child.type in {"softbreak", "hardbreak"} else child.content
            for child in inline.children or []
        )
        if title.split():
            return " ".join(title.split())
    return None


def suggest_project(report: Path) -> str:
    for folder in report.parents:
        if folder == Path.home():
            break
        if folder.name and folder.name.casefold() not in GENERIC_FOLDERS:
            return folder.name
    return UNNAMED_PROJECT


def suggest_source_key(project: str, report: Path) -> str:
    name = report.stem
    if name.casefold() in GENERIC_REPORTS and report.parent.name:
        name = f"{report.parent.name}-{name}"
    parts = [re.sub(r"[\s:/\\]+", "-", part).strip("-") for part in (project, name)]
    return ":".join(["VA", *parts])


def draft_case(
    report: Path,
    additions: list[tuple[str, Path]],
    *,
    project: str | None = None,
    purpose: str = "own_research",
) -> Draft:
    """Everything that follows from the files themselves; nothing is written."""
    if project is not None and not project.strip():
        raise OptionError("--project 不能为空")
    if any(role == "primary_report" for role, _ in additions):
        raise OptionError("主报告只能有一份，已由命令的第一个参数给出")
    materials = []
    for role, path in [("primary_report", report), *additions]:
        material = describe_file(path)
        if any(m["path"] == material["path"] for m in materials):
            raise OptionError(f"同一个文件重复给出：{material['path']}")
        materials.append(material | {"role": role, "label": Path(material["path"]).name})
    main, source = materials[0], Path(materials[0]["path"])
    warnings, title = [], None
    try:
        title = first_heading(report_text(CaseMaterial.model_validate(main)))
        reason = "主报告里没有一级标题"
    except ValueError:
        reason = "主报告不是 UTF-8 文本，读不出一级标题，va read 也无法显示正文"
    if not title:
        warnings.append(f"{reason}；标题暂用文件名，请在清单里改")
    if sum(m["role"] == "translation" for m in materials) > 1:
        warnings.append("有多份 translation；以后 va read 需要用 --material 选择其中一份")
    project = project.strip() if project else suggest_project(source)
    details = CaseDetails(
        project=project,
        title=title or source.stem,
        purpose=purpose,
        source_key=suggest_source_key(project, source),
        category="",
        summary="",
        materials=materials,
        evidence=[{"type": REPORT_EVIDENCE, "path": main["path"], "sha256": main["sha256"]}],
    )
    return Draft(details, warnings)


def write_draft(path: Path, details: CaseDetails) -> Path:
    """Create the manifest exclusively; an existing file or link is never touched."""
    case = details.model_dump(mode="json", exclude={"verification_basis"})
    document = {"schema": INTAKE_SCHEMA, "case": case}
    content = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode()
    path = path.expanduser()
    try:
        with path.open("xb") as stream:
            stream.write(content)
    except FileExistsError as exc:
        raise ValueError(f"已存在，不会覆盖：{path}；请用 --output 指定别的文件名") from exc
    except FileNotFoundError as exc:
        raise ValueError(f"输出文件夹不存在：{path.parent}") from exc
    return path.resolve()


def open_fields(details: CaseDetails) -> list[str]:
    return [text for name, text in OPEN_FIELDS.items() if not getattr(details, name)]


# --- reading ---------------------------------------------------------------------------------


def unique_keys(pairs: list[tuple]) -> dict:
    """Plain JSON parsing keeps the last duplicate and silently drops the other value."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"清单里有重复的字段 {key}，请只保留一个")
        result[key] = value
    return result


def parse_document(path: Path) -> dict:
    try:
        text = path.read_bytes().decode("utf-8-sig")
    except FileNotFoundError as exc:
        raise ValueError(f"找不到清单文件：{path}") from exc
    except IsADirectoryError as exc:
        raise ValueError(f"这是文件夹，不是清单文件：{path}") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"清单不是 UTF-8 文本，请另存为 UTF-8：{path}") from exc
    try:
        document = json.loads(text, object_pairs_hook=unique_keys)
    except json.JSONDecodeError as exc:
        message = (
            f"清单不是有效的 JSON，第 {exc.lineno} 行第 {exc.colno} 列附近有语法错误"
            "（常见原因：少写或多写了逗号、引号没有成对、用了中文引号）"
        )
        if path.suffix.lower() != ".json":
            message += "\n如果这是报告而不是清单，请先运行 vulnarc va init 生成清单"
        raise ValueError(message) from exc
    if not isinstance(document, dict):
        raise ValueError("清单的最外层须是对象，写在 { } 里，包含 schema 和 case 两项")
    if document.get("schema") != INTAKE_SCHEMA:
        raise ValueError(f'清单的 schema 须是 "{INTAKE_SCHEMA}"')
    if not isinstance(document.get("case"), dict):
        raise ValueError("清单缺少 case，或者 case 不是写在 { } 里的对象")
    extra = sorted(set(document) - {"schema", "case"})
    if extra:
        raise ValueError(f"最外层只能有 schema 和 case，请把 {'、'.join(extra)} 移到 case 里面")
    return document


def lower_hashes(value) -> None:
    if isinstance(value, list):
        for item in value:
            lower_hashes(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key == "sha256" and isinstance(item, str):
                value[key] = item.lower()
            else:
                lower_hashes(item)


def dicts(value) -> list[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def cite_primary_report(case: dict) -> None:
    """A rating or reference source that names no file is about the primary report."""
    main = next((m for m in dicts(case.get("materials")) if m.get("role") == "primary_report"), {})
    for item in dicts(case.get("ratings")) + dicts(case.get("reference_cases")):
        source = item.get("source")
        if (
            isinstance(source, dict)
            and not source.get("path")
            and not source.get("sha256")
            and source.get("type", REPORT_EVIDENCE) == REPORT_EVIDENCE
        ):
            named = {key: main[key] for key in ("path", "sha256") if key in main}
            item["source"] = source | {"type": REPORT_EVIDENCE} | named


def read_intake(path: Path) -> tuple[CaseDetails, str]:
    """Validated case and the fingerprint of its normalized content."""
    case = parse_document(path)["case"]
    lower_hashes(case)
    cite_primary_report(case)
    details = CaseDetails.model_validate(case)
    fingerprint = digest(
        json.dumps(details.model_dump(mode="json"), ensure_ascii=False, sort_keys=True).encode()
    )
    return details, fingerprint


def source_problems(details: CaseDetails) -> list[str]:
    """Every unusable original in the manifest, with what to change; one line per cause."""
    refs = [(f"materials 第 {i} 项", ref) for i, ref in enumerate(details.materials, 1)]
    refs += [(f"evidence 第 {i} 项", ref) for i, ref in enumerate(details.evidence, 1)]
    refs += [(f"ratings 第 {i} 项的 source", r.source) for i, r in enumerate(details.ratings, 1)]
    refs += [(f"reference_cases 第 {i} 项的 source", r.source)
             for i, r in enumerate(details.reference_cases, 1)]
    found: dict[str, list[str]] = {}
    for label, ref in refs:
        line = getattr(ref, "line", None)
        try:
            problem, _ = read_material(
                ref.path, ref.sha256, line, absolute_required=True, hash_required=True
            )
            if problem is None:
                continue
            if problem == "required":
                message = "path 和 sha256 都要填写"
            elif problem == "missing" and not Path(ref.path).is_absolute():
                message = f"path 须是绝对路径，收到 {ref.path}"
            elif problem == "missing":
                message = f"找不到文件 {ref.path}；移动过就把 path 改成现在的位置"
            elif problem == "hash":
                message = (
                    f"原件内容与清单不一致（source hash changed）：{ref.path}；核对改动后，"
                    f"把清单里的 {ref.sha256} 全部替换成 {digest(Path(ref.path).read_bytes())}"
                )
            else:
                count = len(Path(ref.path).read_bytes().decode().splitlines())
                message = f"line 引用第 {line} 行，但 {ref.path} 只有 {count} 行"
        except UnicodeDecodeError:
            message = f"原件不是 UTF-8 文本，不能用 line 引用行号：{ref.path}"
        except OSError as exc:
            message = f"原件读取失败（{exc.strerror}）：{ref.path}"
        found.setdefault(message, []).append(label)
    return [f"{'、'.join(labels)}：{message}" for message, labels in found.items()]
