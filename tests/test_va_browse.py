"""Finding, viewing and reading registered cases; synthetic material only."""

import json
import re
import shlex
from pathlib import Path

import pytest
import test_va_update
from test_va_update import files, manifest, metadata, register, va
from typer.testing import CliRunner

from vulnarc.cli import app
from vulnarc.models import CaseDetails, RecordedRating
from vulnarc.storage import dump_yaml, load_yaml

ws = test_va_update.ws
fixed_year = test_va_update.fixed_year
runner = CliRunner()
V2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"


def edit(ws, record_id, **fields):
    path = metadata(ws, record_id)
    dump_yaml(path, load_yaml(path) | fields)


# --- receipt and preview ---------------------------------------------------------------------


@pytest.mark.parametrize("repeat", [False, True])
def test_receipt_view_command_runs_as_printed(tmp_path, ws, repeat):
    intake, _ = manifest(tmp_path, "alpha")
    result = va(ws, "register", intake, "--apply")
    if repeat:
        result = va(ws, "register", intake, "--apply")
    line = next(x for x in result.stdout.splitlines() if x.startswith("查看："))
    args = shlex.split(line.removeprefix("查看："))
    assert args[0] == "vulnarc" and str(ws.resolve()) in args
    shown = runner.invoke(app, args[1:])
    assert shown.exit_code == 0 and "alpha archive" in shown.stdout


def test_preview_says_that_the_workspace_will_be_created(tmp_path, ws):
    intake, _ = manifest(tmp_path, "alpha")
    first = va(ws, "register", intake)
    assert first.exit_code == 0 and not ws.exists()
    assert re.search(r"工作区不存在.*新建.*private workspace", first.stdout)
    assert va(ws, "register", intake, "--apply").exit_code == 0
    other, _ = manifest(tmp_path, "beta")
    assert "工作区不存在" not in va(ws, "register", other).output


def test_receipt_shows_a_rating_that_is_not_the_reporters(tmp_path, ws):
    intake, _ = manifest(tmp_path, "alpha")
    data = json.loads(intake.read_text())
    data["case"]["ratings"][0]["attribution"] = "nvd"
    intake.write_text(json.dumps(data))
    result = va(ws, "register", intake, "--apply")
    assert result.exit_code == 0, result.output
    assert "CVSS 3.1 · 5 · NVD" in result.stdout and "报告自评" not in result.stdout


def test_receipt_and_preview_escape_bidi_and_c1_controls(tmp_path, ws):
    intake, _ = manifest(tmp_path, "alpha", title="t\u202e\x9b", project="p\u202e\x9b",
                         category="c\u202e")
    for options in ([], ["--apply"]):
        result = va(ws, "register", intake, *options)
        assert result.exit_code == 0, result.output
        assert "\u202e" not in result.output and "\x9b" not in result.output
        assert r"\u202e" in result.output


# --- va show ---------------------------------------------------------------------------------


def test_show_has_every_field_needed_to_recognise_a_case(tmp_path, ws):
    record_id, _, _ = register(
        tmp_path, ws, "alpha", cwe=["CWE-79", "CWE-80"], category="stored-xss",
        summary="First line.\nSecond line.", assigned_identifiers=["CVE-2026-12345"],
        external_report_id="PLAT-77", missing_information=["平台回执", "修复版本"],
    )
    result = va(ws, "show", record_id)
    assert result.exit_code == 0
    for text in ["CWE：CWE-79, CWE-80", "本案 CVE/GHSA：CVE-2026-12345", "分类：stored-xss",
                 "First line.", "Second line.", "外部报告号：PLAT-77", "平台回执", "修复版本",
                 str(metadata(ws, record_id).with_name("learning.md"))]:
        assert text in result.stdout
    assert r"\x0a" not in result.stdout
    assert "CVE-2020-0001" not in result.stdout.split("本案 CVE/GHSA：")[1].splitlines()[0]


def test_show_marks_empty_fields(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha", category="", summary="")
    shown = va(ws, "show", record_id).stdout
    for label in ["CWE", "本案 CVE/GHSA", "分类", "摘要", "外部报告号"]:
        assert f"{label}：待补" in shown
    assert "待补信息：未登记" in shown


def test_show_summary_cannot_imitate_another_field(tmp_path, ws):
    record_id, _, _ = register(
        tmp_path, ws, "alpha", summary="ok\n全库校验：vulnarc evil\r\nb\x1b[31m",
        missing_information=["x\n正文：vulnarc evil"],
    )
    lines = va(ws, "show", record_id).stdout.splitlines()
    assert not [x for x in lines if x.startswith(("全库校验：vulnarc evil", "正文：vulnarc evil"))]
    assert any(r"b\x1b[31m" in x for x in lines)


# --- va list ---------------------------------------------------------------------------------


@pytest.fixture
def library(tmp_path, ws):
    first, _, _ = register(tmp_path, ws, "alpha", cwe=["CWE-79"], category="stored-xss",
                           summary="Comment field")
    second, _, _ = register(tmp_path, ws, "beta", assigned_identifiers=["CVE-2026-12345"])
    third, _, _ = register(tmp_path, ws, "Alpha Tools", ratings=[])
    result = va(ws, "update", second, "--submission", "submitted", "--note", "sent",
                "--status", "triaged", "--external-id", "PLAT-77", "--apply")
    assert result.exit_code == 0, result.output
    return ws, first, second, third


def row(result, record_id):
    return next(x for x in result.stdout.splitlines() if x.startswith(record_id))


def test_list_shows_status_and_rating(library):
    ws, first, second, third = library
    result = va(ws, "list")
    assert result.exit_code == 0 and result.stderr == ""
    assert "unknown" in row(result, first) and "5 (3.1 reporter)" in row(result, first)
    assert "submitted" in row(result, second) and "triaged" in row(result, second)
    assert "待补" in row(result, third)
    assert "alpha archive" in row(result, first) and "共 3 份 VA 案例" in result.stdout


@pytest.mark.parametrize(
    "options,expected",
    [
        (["--project", "ALPHA"], {0, 2}),
        (["--project", "alpha tools"], {2}),
        (["--submission", "submitted"], {1}),
        (["--status", "triaged"], {1}),
        (["--status", "unknown"], {0, 2}),
        (["--keyword", "xss"], {0}),
        (["--keyword", "cwe-79"], {0}),
        (["--keyword", "comment"], {0}),
        (["--keyword", "cve-2026-12345"], {1}),
        (["--keyword", "plat-77"], {1}),
        (["--keyword", "archive", "--keyword", "tools"], {2}),
        (["--keyword", "0002"], {1}),
        (["--project", "alpha", "--keyword", "xss"], {0}),
        # A cited past case is not this case's identifier.
        (["--keyword", "CVE-2020-0001"], set()),
        (["--keyword", "nothing-matches"], set()),
    ],
)
def test_list_filters(library, options, expected):
    ws, *ids = library
    result = va(ws, "list", *options)
    assert result.exit_code == 0, result.output
    shown = {i for i, record_id in enumerate(ids)
             if any(x.startswith(record_id) for x in result.stdout.splitlines())}
    assert shown == expected
    assert f"符合条件 {len(expected)} 份，共 3 份 VA 案例" in result.stdout


def test_list_rejects_unknown_status(library):
    assert va(library[0], "list", "--status", "nonsense").exit_code == 2


def test_list_escapes_controls_and_writes_nothing(library):
    ws, first, *_ = library
    edit(ws, first, title="t\x1b[31m\u202e\x9b\nVA-2026-9999 forged", project="p\u2066")
    before = files(ws)
    result = va(ws, "list")
    assert files(ws) == before
    assert not {"\x1b", "\u202e", "\x9b", "\u2066"} & set(result.output)
    assert r"\x1b[31m\u202e\x9b\x0aVA-2026-9999 forged" in row(result, first)


# --- va read: other registered text ----------------------------------------------------------


def test_read_opens_other_text_material_by_number(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    before = files(tmp_path)
    result = va(ws, "read", record_id, "--material", "2")
    assert result.exit_code == 0, result.output
    assert result.stdout == "inert alpha\n"
    assert "poc" in result.stderr and "SHA-256 已核对" in result.stderr
    assert files(tmp_path) == before


@pytest.mark.parametrize("kind", ["primary", "translation"])
def test_explicit_report_still_conflicts_with_other_roles(tmp_path, ws, kind):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    result = va(ws, "read", record_id, "--report", kind, "--material", "2")
    assert result.exit_code == 2 and result.stdout == ""
    assert "角色不是" in result.stderr


def test_other_material_is_checked_and_binary_is_refused(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    poc = tmp_path / "originals/alpha/poc.txt"
    poc.write_text("changed")
    changed = va(ws, "read", record_id, "--material", "2")
    assert changed.exit_code == 1 and changed.stdout == "" and "SHA-256 变化" in changed.stderr
    archive = tmp_path / "poc.zip"
    archive.write_bytes(b"PK\x03\x04\x00")
    assert va(ws, "update", record_id, "--add", f"poc={archive}", "--apply").exit_code == 0
    binary = va(ws, "read", record_id, "--material", "3")
    assert binary.exit_code == 1 and binary.stdout == "" and "不是 UTF-8 文本" in binary.stderr


def test_script_layout_is_source_not_markdown(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    script = tmp_path / "poc.py"
    script.write_text("# setup\nname = '__init__'\n\n\n* not a list\n<b>inert</b>\n")
    note = tmp_path / "receipt.md"
    note.write_text("# Receipt heading\n\n**accepted**\n")
    added = va(ws, "update", record_id, "--add", f"poc={script}", "--add", f"receipt={note}",
               "--apply")
    assert added.exit_code == 0, added.output
    shown = va(ws, "read", record_id, "--material", "3", "--pretty")
    assert shown.exit_code == 0, shown.output
    for text in ["# setup", "name = '__init__'", "* not a list", "<b>inert</b>"]:
        assert text in shown.stdout
    assert "poc" in shown.stderr and "主报告  ·" not in shown.stderr
    receipt = va(ws, "read", record_id, "--material", "4", "--pretty")
    assert "Receipt heading" in receipt.stdout and "**accepted**" not in receipt.stdout


def test_materials_prints_a_command_for_other_roles(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    listed = va(ws, "materials", record_id)
    command = next(x for x in listed.stderr.splitlines() if "--material" in x)
    opened = runner.invoke(app, shlex.split(command.split("：", 1)[1])[1:])
    assert opened.exit_code == 0 and opened.stdout == "inert alpha\n"


# --- CVSS versions and attributions ----------------------------------------------------------


@pytest.mark.parametrize(
    "attribution", ["reporter", "reporter_alternative", "vendor", "nvd", "cna"]
)
@pytest.mark.parametrize(
    "version,vector",
    [("2.0", V2), ("3.0", "CVSS:3.0/AV:N"), ("3.1", "CVSS:3.1/AV:N"), ("4.0", "CVSS:4.0/AV:N")],
)
def test_rating_versions_and_attributions(version, vector, attribution):
    value = RecordedRating(version=version, score=7.5, vector=vector, attribution=attribution,
                           source={"type": "existing_report"})
    assert value.version == version


@pytest.mark.parametrize(
    "version,vector",
    [("2.0", f"CVSS:2.0/{V2}"), ("2.0", f"({V2})"), ("2.0", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
     ("2.0", "CVSS:3.1/AV:N"), ("3.0", "CVSS:3.1/AV:N"), ("3.1", "CVSS:3.0/AV:N"), ("3.1", V2)],
)
def test_vector_must_match_version_and_the_error_explains_it(tmp_path, ws, version, vector):
    intake, _ = manifest(tmp_path, "alpha")
    data = json.loads(intake.read_text())
    data["case"]["ratings"][0] |= {"version": version, "vector": vector}
    intake.write_text(json.dumps(data))
    result = va(ws, "register", intake)
    assert result.exit_code == 1
    assert "2.0" in result.stderr and "Au" in result.stderr and "CVSS:3.1/" in result.stderr


def test_v2_nvd_rating_is_kept_from_registration_to_show(tmp_path, ws):
    intake, _ = manifest(tmp_path, "alpha")
    data = json.loads(intake.read_text())
    data["case"]["ratings"][0] |= {"version": "2.0", "vector": V2, "score": 7.5,
                                   "attribution": "nvd"}
    intake.write_text(json.dumps(data))
    result = va(ws, "register", intake, "--apply")
    assert result.exit_code == 0, result.output
    record_id = re.findall(r"VA-2026-\d{4}", result.stdout)[0]
    assert "CVSS 2.0 · 7.5 · nvd" in va(ws, "show", record_id).stdout
    assert "7.5 (2.0 nvd)" in row(va(ws, "list"), record_id)
    assert V2 in metadata(ws, record_id).with_name("case.md").read_text()
    assert va(ws, "check").exit_code == 0


def test_schema_lists_the_new_values():
    path = Path(__file__).parents[1] / "schemas/vacase.schema.json"
    properties = json.loads(path.read_text())["$defs"]["RecordedRating"]["properties"]
    assert properties["version"]["enum"] == ["2.0", "3.0", "3.1", "4.0"]
    assert {"nvd", "cna"} < set(properties["attribution"]["enum"])
    assert "ratings" in CaseDetails.model_fields
