"""Pydantic errors in plain Chinese: which field, what is wrong, which values are allowed."""

import re
from difflib import get_close_matches

from pydantic import ValidationError

from .models import CaseDetails

LABELS = {
    "project": "项目", "title": "标题", "purpose": "用途", "source_key": "来源标识",
    "legacy_ids": "原编号", "category": "分类", "cwe": "弱点编号", "ratings": "评分",
    "assigned_identifiers": "本案 CVE/GHSA", "reference_cases": "参考案例",
    "materials": "材料", "evidence": "登记依据", "submission_status": "提交状态",
    "submission_basis": "状态依据", "submission_note": "提交说明",
    "processing_status": "平台处理状态", "planned_channel": "计划渠道",
    "planned_submission_date_raw": "计划提交日", "external_report_id": "外部报告号",
    "reported_versions": "报告所述版本", "summary": "摘要", "learning_notes": "学习笔记",
    "missing_information": "待补信息", "version": "CVSS 版本", "score": "分数",
    "vector": "CVSS 向量", "attribution": "评分归属", "source": "依据",
    "identifier": "编号", "path": "路径", "sha256": "文件哈希", "line": "行号",
    "role": "角色", "label": "名称", "type": "类型",
}
# Cross-field rules, keyed by the text the models raise.
RULES = {
    "submitted case requires explicit basis and note":
        "submission_status 为 submitted 时，submission_basis 须是 user_instruction 或 "
        "platform_receipt，并且 submission_note 要写明依据",
    "submitted case requires matching evidence":
        "submission_status 为 submitted 时，evidence 里至少要有一项的 type "
        "与 submission_basis 相同",
    "reference identifier cannot be assigned to this case":
        "同一个编号不能同时出现在 reference_cases（参考案例）和 assigned_identifiers（本案编号）里",
    "VA source_key must use the VA: namespace":
        "source_key（来源标识）须以 VA: 开头，例如 VA:项目名:报告名",
    "a primary report is required": "materials 里至少要有一项的 role 是 primary_report（主报告）",
    "CVSS vector/version mismatch":
        "vector 须与 version 一致：3.0、3.1、4.0 以 CVSS:版本/ 开头，例如 CVSS:3.1/AV:N/…；"
        "2.0 直接以 AV: 开头并含 Au:，不带 CVSS: 前缀和括号，例如 AV:N/AC:L/Au:N/C:P/I:P/A:P",
    "duplicate history event id": "history 里有重复的事件编号",
    "correction must reference an earlier history event": "history 的更正事件须指向更早的事件",
}
PATTERNS = {
    r"^[a-f0-9]{64}$": "须是 64 位十六进制的 SHA-256",
    r"^CWE-[0-9]+$": "须写成 CWE-数字，例如 CWE-79",
    r"^VA-[0-9]{4}-[0-9]{4,}$": "须写成 VA-年份-序号，例如 VA-2026-0001",
}
TYPES = {
    "string_type": "须是文字",
    "list_type": "须是列表，写在 [ ] 里",
    "dict_type": "须是对象，写在 { } 里",
    "model_type": "须是对象，写在 { } 里",
    "model_attributes_type": "须是对象，写在 { } 里",
    "int_type": "须是整数",
    "int_parsing": "须是整数",
    "int_from_float": "须是整数",
    "float_type": "须是数字",
    "float_parsing": "须是数字",
    "finite_number": "须是有限的数字",
    "string_too_short": "不能为空",
}


def field_name(location: tuple) -> str:
    """('ratings', 0, 'score') → "ratings 第 1 项的 score（分数）"."""
    text = ""
    for part in location:
        if isinstance(part, int):
            text += f" 第 {part + 1} 项"
        else:
            text += f"的 {part}" if text else str(part)
    label = LABELS.get(location[-1]) if location else None
    return f"{text}（{label}）" if label else text


def received(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, dict):
        return "对象"
    if isinstance(value, list):
        return "列表" if value else "空列表"
    text = repr(value)
    return text if len(text) <= 60 else f"{text[:60]}…"


def explain(error: dict) -> str:
    kind, context, value = error["type"], error.get("ctx") or {}, error.get("input")
    if kind == "missing":
        return "缺少这个必填字段"
    if kind == "extra_forbidden":
        close = get_close_matches(str(error["loc"][-1]), CaseDetails.model_fields, n=1)
        return "没有这个字段" + (f"，是不是想写 {close[0]}？" if close else "，请删除或检查拼写")
    if kind == "value_error":
        reason = str(context.get("error", error["msg"]))
        return RULES.get(reason, reason)
    if kind in {"literal_error", "enum"}:
        allowed = re.sub(r"'([^']*)'", r"\1", str(context.get("expected", "")))
        text = f"只能是 {allowed.replace(' or ', '、').replace(', ', '、')}"
    elif kind == "string_pattern_mismatch":
        pattern = context.get("pattern", "")
        text = PATTERNS.get(pattern, f"格式不对，须匹配 {pattern}")
    elif kind == "too_short":
        text = f"至少要有 {context.get('min_length', 1)} 项"
    elif kind == "greater_than_equal":
        text = f"不能小于 {context.get('ge')}"
    elif kind == "less_than_equal":
        text = f"不能大于 {context.get('le')}"
    elif kind == "greater_than":
        text = f"须大于 {context.get('gt')}"
    elif kind.startswith(("datetime_", "timezone_")):
        text = "须是带日期的时间，例如 2026-12-20T00:00:00Z"
    else:
        text = TYPES.get(kind, f"不符合要求（{error['msg']}）")
    return text if kind == "string_too_short" else f"{text}，收到 {received(value)}"


def validation_problems(exc: ValidationError) -> list[str]:
    problems = []
    for error in exc.errors():
        name = field_name(error["loc"])
        problems.append(f"{name}：{explain(error)}" if name else explain(error))
    return problems
