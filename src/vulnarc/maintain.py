"""Changes to registered VA cases: planned read-only, then written as one history event."""

import os
import re
from collections.abc import Iterator
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import date as Date
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from .history import append_change
from .models import ProcessingStatus, SubmissionStatus, VACase
from .storage import (
    RECORD_ERRORS,
    contained,
    decode_yaml,
    digest,
    error_reason,
    metadata_files,
    read_for_update,
    require_workspace,
    update_record,
)


class Basis(StrEnum):
    USER = "user_instruction"
    RECEIPT = "platform_receipt"


class OptionError(ValueError):
    """The command line itself is wrong, independent of the stored case."""


FIELD_LABELS = {
    "submission_status": "提交状态",
    "submission_basis": "状态依据",
    "submission_note": "提交说明",
    "processing_status": "平台处理状态",
    "external_report_id": "外部报告号",
    "assigned_identifiers": "本案 CVE/GHSA",
}
IDENTIFIERS = {
    "CVE": re.compile(r"CVE-[0-9]{4}-[0-9]{4,}"),
    "GHSA": re.compile(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}"),
}
LINE_LIMIT = 200


@dataclass
class Reference:
    """One place in the record that repeats a path and hash; citations also have a number."""

    label: str
    ref: dict[str, Any]
    number: int | None = None


@dataclass
class CasePlan:
    record_id: str
    path: Path
    data: dict[str, Any]
    fingerprint: str
    report: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class RelinkPlan:
    cases: list[CasePlan] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)


def references(data: dict[str, Any]) -> Iterator[Reference]:
    """Materials first, then evidence, ratings and reference cases numbered in stored order."""
    for index, ref in enumerate(data["materials"], 1):
        yield Reference(f"材料 {index}", ref)
    number = 0
    for label, refs in (
        ("登记依据", data["evidence"]),
        ("评分依据", [r["source"] for r in data.get("ratings") or []]),
        ("参考案例依据", [r["source"] for r in data.get("reference_cases") or []]),
    ):
        for ref in refs:
            number += 1
            yield Reference(label, ref, number)


def by_path(data: dict[str, Any]) -> dict[str | None, list[Reference]]:
    groups: dict[str | None, list[Reference]] = {}
    for item in references(data):
        groups.setdefault(item.ref.get("path"), []).append(item)
    return groups


def differences(before: dict[str, Any], after: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        key: {"before": before.get(key), "after": value}
        for key, value in after.items()
        if before.get(key) != value
    }


def describe_file(path: Path) -> dict[str, str]:
    path = path.expanduser().resolve()
    if not path.is_file():
        raise ValueError(f"文件不存在：{path}")
    return {"path": str(path), "sha256": digest(path.read_bytes())}


def parse_pair(value: str, option: str, example: str) -> tuple[str, str]:
    left, separator, right = value.partition("=")
    if not separator or not left.strip() or not right.strip():
        raise OptionError(f"{option} 的写法是 {example}，收到 {value!r}")
    return left.strip(), right.strip()


def parse_lines(values: list[str]) -> dict[int, int]:
    result = {}
    for value in values:
        left, right = parse_pair(value, "--line", "编号=新行号（例如 2=15）")
        if not (left.isdecimal() and right.isdecimal() and int(left) and int(right)):
            raise OptionError(f"--line 的编号和行号都须是从 1 开始的整数，收到 {value!r}")
        result[int(left)] = int(right)
    return result


def parse_date(value: str | None) -> tuple[str | None, str | None]:
    """(actual_at, date_raw). A bare date stays a date; no time of day is invented."""
    if value is None:
        return None, None
    try:
        return None, Date.fromisoformat(value).isoformat()
    except ValueError:
        pass
    try:
        moment = datetime.fromisoformat(value)
    except ValueError as exc:
        raise OptionError(f"--date 须是有效日期，例如 2026-12-20，收到 {value!r}") from exc
    return (moment.isoformat() if moment.tzinfo else None), value


def parse_identifier(value: str) -> str:
    text = value.strip()
    prefix, _, rest = text.partition("-")
    text = f"{prefix.upper()}-{rest.lower()}"
    pattern = IDENTIFIERS.get(prefix.upper())
    if not pattern or not pattern.fullmatch(text):
        raise OptionError(f"不是有效的 CVE/GHSA 编号：{value!r}")
    return text


def line_preview(lines: list[str], number: int) -> str:
    text = lines[number - 1].removeprefix("\ufeff").strip()
    if len(text) > LINE_LIMIT:
        return f"{text[:LINE_LIMIT]}…（该行共 {len(text)} 字符）"
    return text or "（空行）"


def refresh_references(plan: CasePlan, corrections: dict[int, int]) -> None:
    """Bring every reference to the current bytes, one read per file."""
    known = {item.number for item in references(plan.data) if item.number}
    unknown = sorted(set(corrections) - known)
    if unknown:
        raise OptionError(f"--line 的编号须在 1..{len(known)} 范围内，收到 {unknown[0]}")
    problems = []
    for path, group in by_path(plan.data).items():
        labels = "、".join(item.label for item in group)
        corrected = [item for item in group if item.number in corrections]
        reason = None
        if not path or not Path(path).is_absolute():
            reason = "没有绝对路径"
        elif not Path(path).is_file():
            reason = "原件缺失；如果移动过，请用 va relink"
        else:
            try:
                content = Path(path).read_bytes()
            except OSError as exc:
                reason = f"原件读取失败（{exc.strerror}）"
        if reason:
            message = f"{path or '（空路径）'}（{labels}）：{reason}"
            if corrected:
                raise ValueError(f"无法改行号，{message}")
            plan.warnings.append(f"引用保持不变，{message}")
            continue
        current = digest(content)
        stale = sorted({str(i.ref.get("sha256")) for i in group if i.ref.get("sha256") != current})
        if not stale and not corrected:
            continue
        if stale:
            plan.report.append(f"原件内容已变化：{path}")
            plan.report.append(
                f"  SHA-256：{'、'.join(s[:12] for s in stale)} → {current[:12]}"
                f"，更新全部 {len(group)} 处引用（{labels}）"
            )
        else:
            plan.report.append(f"更正行号：{path}")
        for item in group:
            item.ref["sha256"] = current
        cited = [item for item in group if item.number and item.ref.get("line")]
        cited += [item for item in corrected if item not in cited]
        if not cited:
            continue
        try:
            lines = content.decode("utf-8").splitlines()
        except UnicodeDecodeError as exc:
            raise ValueError(f"原件不是 UTF-8 文本，无法核对引用行号：{path}") from exc
        plan.report.append("  请核对引用行号，内容可能已经错位（更正用 --line 编号=新行号）：")
        for item in sorted(cited, key=lambda i: i.number):
            old, new = item.ref.get("line"), corrections.get(item.number, item.ref.get("line"))
            item.ref["line"] = new
            moved = f"第 {old or '—'} 行改为第 {new} 行" if old != new else f"第 {new} 行"
            if new > len(lines):
                problems.append(
                    f"[{item.number}] {item.label}引用第 {new} 行，但 {path} 现在只有 "
                    f"{len(lines)} 行；请加 --line {item.number}=新行号"
                )
            else:
                current_text = line_preview(lines, new)
                plan.report.append(f"  [{item.number}] {item.label} · {moved}：{current_text}")
    if problems:
        raise ValueError("\n".join(problems))


def change_submission(data, submission, basis, note, evidence) -> str | None:
    """Apply the submission fact; returns the evidence type for an accompanying file."""
    data["submission_status"] = submission.value
    stored = data.get("submission_basis") or "unknown"
    effective = basis.value if basis else stored
    if note:
        data["submission_note"] = note
    if submission == SubmissionStatus.SUBMITTED:
        if effective == "unknown":
            effective = Basis.USER.value
        if not data.get("submission_note"):
            raise OptionError("登记为 submitted 需要用 --note 写明依据，例如提交日期和渠道")
        recorded = any(e.get("type") == effective for e in data["evidence"])
        if effective == Basis.RECEIPT and not recorded and not evidence:
            raise OptionError("platform_receipt 需要用 --evidence 指定回执文件")
    data["submission_basis"] = effective
    return None if effective == "unknown" else effective


def plan_update(
    workspace: Path,
    record_id: str,
    *,
    submission: SubmissionStatus | None = None,
    basis: Basis | None = None,
    status: ProcessingStatus | None = None,
    external_id: str | None = None,
    assign: list[str] | None = None,
    unassign: list[str] | None = None,
    add: list[str] | None = None,
    evidence: Path | None = None,
    lines: list[str] | None = None,
    note: str | None = None,
    date: str | None = None,
) -> CasePlan:
    """Build the complete new record without writing; applying it only stores this result."""
    corrections = parse_lines(lines or [])
    actual_at, date_raw = parse_date(date)
    new_ids = [parse_identifier(v) for v in assign or []]
    dropped = [parse_identifier(v) for v in unassign or []]
    additions = [parse_pair(v, "--add", "角色=路径（例如 translation=报告.zh.md）")
                 for v in add or []]
    note = note.strip() if note else None
    if external_id is not None and not external_id.strip():
        raise OptionError("--external-id 不能为空")
    if basis and not (submission or evidence):
        raise OptionError("--basis 须与 --submission 或 --evidence 一起使用")
    if evidence and not (basis or submission):
        raise OptionError("--evidence 需要用 --basis 说明是用户口径还是平台回执")

    path, data, fingerprint = read_for_update(workspace, record_id)
    if data.get("kind") != "va_case":
        raise ValueError(f"{record_id} 不是 VA 案例")
    VACase.model_validate(data)
    before = deepcopy(data)
    plan = CasePlan(record_id, path, data, fingerprint)
    refresh_references(plan, corrections)

    evidence_type = basis.value if basis else None
    if submission:
        evidence_type = change_submission(data, submission, basis, note, evidence)
    proofs = []
    if evidence:
        if not evidence_type:
            raise OptionError("--evidence 需要用 --basis 说明是用户口径还是平台回执")
        proofs.append(describe_file(evidence))
    elif submission == SubmissionStatus.SUBMITTED and not any(
        e.get("type") == evidence_type for e in data["evidence"]
    ):
        # The user's word is about the registered report itself, so that is what gets cited.
        main = next(ref for ref in data["materials"] if ref["role"] == "primary_report")
        if not Path(main["path"]).is_file():
            raise ValueError("主报告原件缺失，无法作为依据；请用 --evidence 指定依据文件")
        proofs.append({"path": main["path"], "sha256": main["sha256"]})
    proofs = [{"type": evidence_type, **proof, "line": None, "note": note, "date_raw": date_raw}
              for proof in proofs]
    data["evidence"] = [*data["evidence"], *deepcopy(proofs)]
    if status:
        data["processing_status"] = status.value
    if external_id is not None:
        data["external_report_id"] = external_id.strip()
    change_identifiers(data, new_ids, dropped)
    for proof in proofs:
        plan.report.append(f"新增依据：{proof['type']} · {proof['path']}")
    for role, name in additions:
        material = describe_file(Path(name))
        if any(m["role"] == role and str(Path(m["path"]).resolve()) == material["path"]
               for m in data["materials"]):
            raise ValueError(f"该材料已登记为 {role}：{material['path']}")
        if role in {"primary_report", "translation"} and any(
            m["role"] == role for m in data["materials"]
        ):
            plan.warnings.append(f"已有 {role}；以后 va read 需要用 --material 选择其中一份")
        data["materials"] = [
            *data["materials"], material | {"role": role, "label": Path(material["path"]).name}
        ]
        plan.report.append(f"新增材料：{role} · {material['path']}")

    changes = differences(before, data)
    if not changes and not note:
        reason = "没有可更新的内容：原件未变化，也没有提供新值"
        raise ValueError("\n".join([reason, *plan.warnings]))
    plan.report[:0] = [
        f"{label}：{show_value(changes[key]['before'])} → {show_value(changes[key]['after'])}"
        for key, label in FIELD_LABELS.items()
        if key in changes
    ]
    if note:
        plan.report.append(f"备注：{note}")
    if date_raw:
        plan.report.append(f"日期：{date_raw}")
    append_change(data, changes, "case_update", actual_at=actual_at, date_raw=date_raw,
                  note=note, evidence=proofs)
    VACase.model_validate(data)
    return plan


def change_identifiers(data: dict[str, Any], new_ids: list[str], dropped: list[str]) -> None:
    current = list(data.get("assigned_identifiers") or [])
    folded = {value.casefold() for value in current}
    cited = {r["identifier"].casefold() for r in data.get("reference_cases") or []}
    for value in dropped:
        if value.casefold() not in folded:
            raise ValueError(f"本案没有登记过 {value}")
    current = [v for v in current if v.casefold() not in {d.casefold() for d in dropped}]
    for value in new_ids:
        if value.casefold() in cited:
            raise ValueError(f"{value} 已登记为参考案例，不能同时作为本案编号")
        if value.casefold() not in {v.casefold() for v in current}:
            current.append(value)
    if new_ids or dropped:
        data["assigned_identifiers"] = current


def show_value(value: Any) -> str:
    if isinstance(value, list):
        return "、".join(map(str, value)) or "无"
    return "无" if value in (None, "") else str(value)


def store(workspace: Path, plan: CasePlan) -> str:
    return update_record(workspace, plan.path, plan.data, plan.fingerprint).name


def plan_relink(workspace: Path, old: Path, new: Path) -> RelinkPlan:
    """Match by path component; only files whose bytes equal every recorded hash are moved."""
    old, new = Path(os.path.abspath(old.expanduser())), Path(os.path.abspath(new.expanduser()))
    if old == new:
        raise OptionError("旧位置和新位置相同")
    require_workspace(workspace)
    prefixes = {old, old.resolve()}  # Registered paths may already have symlinks resolved.
    result = RelinkPlan()
    hashes: dict[Path, str] = {}
    for path in metadata_files(workspace):
        try:
            content = contained(workspace, path).read_bytes()
            data = decode_yaml(content)
            if data.get("kind") != "va_case":
                continue
            VACase.model_validate(data)
        except RECORD_ERRORS as exc:
            result.unreadable.append(f"{path}: {error_reason(exc)}")
            continue
        before = deepcopy(data)
        plan = CasePlan(data["id"], path, data, digest(content))
        for source, group in by_path(data).items():
            prefix = next((p for p in prefixes if source and Path(source).is_relative_to(p)), None)
            if prefix is None:
                continue
            target = new / Path(source).relative_to(prefix)
            problem = None
            try:
                if target not in hashes:
                    hashes[target] = digest(target.read_bytes()) if target.is_file() else ""
                if not hashes[target]:
                    problem = "新位置没有这个文件"
                elif {item.ref.get("sha256") for item in group} != {hashes[target]}:
                    problem = "哈希不一致"
            except OSError as exc:
                problem = f"读取失败（{exc.strerror}）"
            if problem:
                result.skipped.append(f"{plan.record_id} · {problem}：{source} → {target}")
                continue
            for item in group:
                item.ref["path"] = str(target)
            plan.report.append(f"{source} → {target}（{len(group)} 处引用）")
        if plan.report:
            append_change(data, differences(before, data), "case_relink", note=f"{old} → {new}")
            result.cases.append(plan)
    return result
