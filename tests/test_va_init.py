"""Manifest drafts and readable manifest errors; synthetic material only."""

import json
import re

import pytest
from typer.testing import CliRunner

from vulnarc import compat
from vulnarc.cli import app
from vulnarc.models import CaseDetails
from vulnarc.storage import digest, load_yaml

runner = CliRunner()
BOM = b"\xef\xbb\xbf"
RAW_PYDANTIC = re.compile(
    r"validation error|errors\.pydantic|Field required|Input should|Value error|"
    r"Extra inputs|String should|List should|\[type="
)


@pytest.fixture(autouse=True)
def fixed_year(monkeypatch):
    monkeypatch.setattr("vulnarc.va.local_year", lambda: "2026")


@pytest.fixture
def here(tmp_path, monkeypatch):
    """The current directory, where drafts are written by default."""
    folder = tmp_path / "desk"
    folder.mkdir()
    monkeypatch.chdir(folder)
    return folder


@pytest.fixture
def ws(tmp_path):
    return tmp_path / "private workspace"


REPORT = "# Synthetic title\n\nBody\n"


def write_report(tmp_path, name="demo-app/reports/stored note.md", text=REPORT):
    path = tmp_path / "originals" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return path


def va(*args):
    return runner.invoke(app, ["va", *map(str, args)])


def init(*args):
    result = va("init", *args)
    assert result.exit_code == 0, result.output
    return result


def draft(folder, name="stored note.intake.json"):
    return json.loads((folder / name).read_text(encoding="utf-8"))


def save(path, document, encoding="utf-8"):
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding=encoding)


def register(intake, ws, *extra):
    return va("register", intake, "--workspace", ws, *extra)


def refused(intake, ws):
    """A rejected manifest: nothing written, no raw Pydantic text; returns the message."""
    result = register(intake, ws, "--apply")
    assert result.exit_code == 1, result.output
    assert result.stdout == "" and not ws.exists()
    assert not isinstance(result.exception, (TypeError, AttributeError, KeyError))
    assert not RAW_PYDANTIC.search(result.stderr), result.stderr
    assert "\\x0a" not in result.stderr
    return result.stderr


@pytest.fixture
def ready(tmp_path, here):
    """(manifest path, its document), written by hand so these tests do not need va init."""
    report = write_report(tmp_path).resolve()
    ref = {"path": str(report), "sha256": digest(report.read_bytes())}
    document = {"schema": "vulnarc-case-intake-v1", "case": {
        "project": "demo-app", "title": "Synthetic title", "purpose": "own_research",
        "source_key": "VA:demo-app:stored-note", "category": "", "summary": "",
        "materials": [ref | {"role": "primary_report", "label": "stored note.md"}],
        "evidence": [ref | {"type": "existing_report"}],
    }}
    path = here / "manifest.json"
    save(path, document)
    return path, document


# --- va init: the draft ------------------------------------------------------------------------


def test_from_one_markdown_report_to_registered_case(tmp_path, here, ws):
    report = write_report(tmp_path)
    original = report.read_bytes()
    init(report)
    intake = here / "stored note.intake.json"
    preview = register(intake, ws)
    assert preview.exit_code == 0, preview.output
    assert not ws.exists()
    applied = register(intake, ws, "--apply")
    assert applied.exit_code == 0, applied.output
    assert "VA-2026-0001" in applied.stdout
    assert va("read", "VA-2026-0001", "--workspace", ws).stdout == original.decode()
    assert va("check", "--workspace", ws).exit_code == 0
    assert report.read_bytes() == original


def test_draft_fills_paths_hashes_and_title_only(tmp_path, here):
    text = "# Title here\n\nCWE-79 CVSS:3.1/AV:N/AC:L 9.8 CVE-2024-0001 GHSA-aaaa-bbbb-cccc\n"
    report = write_report(tmp_path, text=text)
    result = init(report)
    document = draft(here)
    assert document["schema"] == "vulnarc-case-intake-v1"
    case = document["case"]
    ref = {"path": str(report.resolve()), "sha256": digest(report.read_bytes())}
    assert case["materials"] == [ref | {"role": "primary_report", "label": "stored note.md"}]
    assert {k: case["evidence"][0][k] for k in ref} == ref
    assert (case["title"], case["project"]) == ("Title here", "demo-app")
    assert case["source_key"] == "VA:demo-app:stored-note"
    assert case["cwe"] == case["ratings"] == case["assigned_identifiers"] == []
    assert case["reference_cases"] == []
    assert case["category"] == case["summary"] == ""
    assert case["submission_status"] == "unknown"
    for word in ("评分", "CWE", "CVE/GHSA", "分类", "摘要"):
        assert word in result.stdout.split("还缺")[1]


def test_draft_offers_every_editable_field(tmp_path, here):
    init(write_report(tmp_path))
    assert set(draft(here)["case"]) == set(CaseDetails.model_fields) - {"verification_basis"}


def test_translation_and_other_materials(tmp_path, here, ws):
    report = write_report(tmp_path)
    zh = write_report(tmp_path, "demo-app/reports/note.zh.md", "# 中文标题\n")
    poc = write_report(tmp_path, "demo-app/poc/inert.bin", b"\x00\x01")
    init(report, "--translation", zh, "--add", f"poc={poc}")
    materials = draft(here)["case"]["materials"]
    assert [m["role"] for m in materials] == ["primary_report", "translation", "poc"]
    assert [m["sha256"] for m in materials] == [digest(p.read_bytes()) for p in (report, zh, poc)]
    intake = here / "stored note.intake.json"
    assert register(intake, ws, "--apply").exit_code == 0
    shown = va("read", "VA-2026-0001", "--report", "translation", "--workspace", ws)
    assert shown.stdout == "# 中文标题\n"


def test_relative_paths_become_absolute(tmp_path, here):
    (here / "r.md").write_text("# T\n")
    init("r.md", "--project", "p")
    assert draft(here, "r.intake.json")["case"]["materials"][0]["path"] == str(
        (here / "r.md").resolve()
    )


@pytest.mark.parametrize(
    ("text", "title"),
    [
        ("intro\n\n## Second\n\n# First **bold** `code`\n\n# Later\n", "First bold code"),
        ("```sh\n# not a title\n```\n\n# Real\n", "Real"),
        ("Setext title\n============\n", "Setext title"),
        (BOM + "# 带 BOM 的标题\r\n正文\r\n".encode(), "带 BOM 的标题"),
        ("#\n\n# Not empty\n", "Not empty"),
        ("> # Quoted\n\n# Own\n", "Own"),
        ("# See [the docs](https://example.invalid) &amp; <T>\n", "See the docs & <T>"),
    ],
)
def test_title_is_the_first_level_one_heading(tmp_path, here, text, title):
    init(write_report(tmp_path, text=text))
    assert draft(here)["case"]["title"] == title


@pytest.mark.parametrize("text", ["## Only level two\n", "", b"\xff\xfe\x00", b"%PDF-1.7"])
def test_without_a_heading_the_file_name_is_used_and_reported(tmp_path, here, ws, text):
    result = init(write_report(tmp_path, text=text))
    assert draft(here)["case"]["title"] == "stored note"
    assert "一级标题" in result.stderr
    assert register(here / "stored note.intake.json", ws).exit_code == 0


def test_options_override_suggestions(tmp_path, here):
    init(write_report(tmp_path), "--project", "My App", "--purpose", "study", "-o", "x.json")
    case = draft(here, "x.json")["case"]
    assert (case["project"], case["purpose"]) == ("My App", "study")
    assert case["source_key"] == "VA:My-App:stored-note"


def test_generic_file_names_get_distinct_source_keys(tmp_path, here):
    keys = set()
    for folder in ("one", "two"):
        report = write_report(tmp_path, f"demo-app/{folder}/report.md")
        init(report, "--project", "demo-app", "-o", f"{folder}.json")
        keys.add(draft(here, f"{folder}.json")["case"]["source_key"])
    assert keys == {"VA:demo-app:one-report", "VA:demo-app:two-report"}


@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_existing_output_is_never_overwritten(tmp_path, here, kind):
    report = write_report(tmp_path)
    target = here / "stored note.intake.json"
    if kind == "file":
        target.write_text("mine")
    else:
        target.symlink_to(here / "elsewhere.json")
    result = va("init", report)
    assert result.exit_code == 1 and "已存在" in result.stderr and "--output" in result.stderr
    assert not (here / "elsewhere.json").exists()
    assert kind == "symlink" or target.read_text() == "mine"
    assert va("init", report, "--output", report).exit_code == 1
    assert report.read_text().startswith("# Synthetic title")


@pytest.mark.parametrize(
    ("args", "code", "message"),
    [
        (["missing.md"], 1, "missing.md"),
        (["{report}", "--translation", "missing.zh.md"], 1, "missing.zh.md"),
        (["{report}", "--translation", "{report}"], 2, "重复"),
        (["{report}", "--add", "poc"], 2, "角色=路径"),
        (["{report}", "--add", "primary_report={other}"], 2, "主报告"),
        (["{report}", "--project", " "], 2, "--project"),
        (["{report}", "--output", "nowhere/x.json"], 1, "nowhere"),
    ],
)
def test_bad_arguments_write_nothing(tmp_path, here, args, code, message):
    names = {"report": write_report(tmp_path), "other": write_report(tmp_path, "a/other.md")}
    result = va("init", *(a.format(**names) for a in args))
    assert result.exit_code == code, result.output
    assert message in result.stderr and result.stdout == ""
    assert list(here.iterdir()) == []


def test_next_command_is_printed_with_quoted_path(tmp_path, here):
    result = init(write_report(tmp_path))
    path = (here / "stored note.intake.json").resolve()
    assert f"vulnarc va register '{path}' --workspace" in result.stdout


def test_control_characters_are_escaped(tmp_path, here):
    result = init(write_report(tmp_path, text="# a\x1b[31mb\n"))
    assert "\x1b" not in result.output
    assert "\x1b" not in (here / "stored note.intake.json").read_text()


def test_shortcut_does_not_add_a_workspace_to_init(monkeypatch):
    received = {}
    monkeypatch.setattr("sys.argv", ["va", "init", "report.md"])
    monkeypatch.setattr(compat, "app", lambda **kw: received.update(kw))
    compat.main()
    assert received["args"] == ["va", "init", "report.md"]


# --- completing the draft by hand ----------------------------------------------------------------


def test_preview_lists_what_is_still_missing(ready, ws):
    path, document = ready
    result = register(path, ws)
    missing = result.stdout.split("还缺")[1]
    assert "评分" in missing and "分类" in missing
    document["case"] |= {"category": "XSS", "summary": "Done.", "cwe": ["CWE-79"]}
    save(path, document)
    missing = register(path, ws).stdout.split("还缺")[1]
    assert "评分" in missing
    assert not any(word in missing for word in ("分类", "摘要", "CWE"))


def test_rating_source_needs_only_a_line(ready, ws):
    path, document = ready
    rating = {"version": "3.1", "score": 5.4, "vector": "CVSS:3.1/AV:N", "attribution": "reporter"}
    document["case"]["ratings"] = [rating | {"source": {"line": 3}}]
    document["case"]["reference_cases"] = [{"identifier": "CVE-2020-0001", "source": {}}]
    save(path, document)
    preview = register(path, ws)
    assert "CVSS 3.1 · 5.4 · reporter" in preview.stdout and "第 3 行" in preview.stdout
    assert register(path, ws, "--apply").exit_code == 0
    data = load_yaml(ws / "cases/private/VA-2026-0001/metadata.yaml")
    main = data["materials"][0]
    for source, line in ((data["ratings"][0]["source"], 3),
                         (data["reference_cases"][0]["source"], None)):
        assert (source["path"], source["sha256"]) == (main["path"], main["sha256"])
        assert (source["type"], source["line"]) == ("existing_report", line)


def test_partial_source_is_not_completed(ready, ws):
    path, document = ready
    rating = {"version": "3.1", "score": 5.4, "vector": "CVSS:3.1/AV:N", "attribution": "vendor"}
    source = {"type": "vendor_page", "path": document["case"]["materials"][0]["path"]}
    document["case"]["ratings"] = [rating | {"source": source}]
    save(path, document)
    assert "sha256" in refused(path, ws)


def test_report_edited_after_init_tells_how_to_fix_the_manifest(ready, ws):
    path, document = ready
    ref = document["case"]["materials"][0]
    with open(ref["path"], "a") as stream:
        stream.write("more\n")
    message = refused(path, ws)
    current = digest(open(ref["path"], "rb").read())
    assert "source hash changed" in message
    assert ref["sha256"] in message and current in message
    path.write_text(path.read_text().replace(ref["sha256"], current))
    assert register(path, ws).exit_code == 0


def test_every_bad_material_is_listed(ready, ws):
    path, document = ready
    case = document["case"]
    case["materials"] += [
        {"role": "poc", "label": "a", "path": "/nowhere/a", "sha256": "0" * 64},
        {"role": "poc", "label": "b", "path": "relative/b", "sha256": "0" * 64},
    ]
    case["evidence"][0]["line"] = 99
    save(path, document)
    message = refused(path, ws)
    assert "/nowhere/a" in message and "绝对路径" in message and "relative/b" in message
    assert "99" in message and "3 行" in message


def test_same_source_key_for_another_report_explains_both_ways_out(ready, ws, tmp_path, here):
    path, _ = ready
    assert register(path, ws, "--apply").exit_code == 0
    init(write_report(tmp_path, "demo-app/v2/stored note.md", "# Other\n"), "--project", "demo-app",
         "-o", "second.json")
    result = register(here / "second.json", ws)
    assert result.exit_code == 1
    assert "va update VA-2026-0001" in result.stderr and "source_key" in result.stderr


# --- accepted encodings ---------------------------------------------------------------------------


def test_uppercase_hash_is_the_same_manifest(ready, ws):
    path, document = ready
    assert register(path, ws, "--apply").exit_code == 0
    for ref in document["case"]["materials"] + document["case"]["evidence"]:
        ref["sha256"] = ref["sha256"].upper()
    save(path, document)
    result = register(path, ws, "--apply")
    assert result.exit_code == 0, result.output
    assert "未重复分配" in result.stdout


def test_uppercase_hash_is_stored_in_lower_case(ready, ws):
    path, document = ready
    document["case"]["materials"][0]["sha256"] = document["case"]["materials"][0]["sha256"].upper()
    save(path, document)
    assert register(path, ws, "--apply").exit_code == 0
    data = load_yaml(ws / "cases/private/VA-2026-0001/metadata.yaml")
    assert data["materials"][0]["sha256"] == data["evidence"][0]["sha256"]
    assert va("check", "--workspace", ws).exit_code == 0


def test_manifest_with_bom(ready, ws):
    path, document = ready
    save(path, document, encoding="utf-8-sig")
    assert path.read_bytes().startswith(BOM)
    result = register(path, ws, "--apply")
    assert result.exit_code == 0, result.output


# --- readable errors ------------------------------------------------------------------------------


def rating(**changes):
    value = {"version": "3.1", "score": 5, "vector": "CVSS:3.1/AV:N", "attribution": "reporter",
             "source": {"line": 1}}
    return [value | changes]


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"project": ""}, ["project", "项目", "不能为空"]),
        ({"title": None}, ["title", "标题", "文字"]),
        ({"purpose": "fun"}, ["purpose", "own_research", "study", "fun"]),
        ({"submission_status": "sent"}, ["submission_status", "not_submitted", "submitted"]),
        ({"cwe": ["79"]}, ["cwe 第 1 项", "CWE-79", "'79'"]),
        ({"cwe": "CWE-79"}, ["cwe", "列表"]),
        ({"materials": []}, ["materials", "至少"]),
        ({"ratings": rating(score=11)}, ["ratings 第 1 项", "score", "10", "11"]),
        ({"ratings": rating(score="high")}, ["score", "数字", "high"]),
        ({"ratings": rating(version="5")}, ["version", "3.1", "4.0"]),
        ({"ratings": rating(version="4.0")}, ["ratings 第 1 项", "vector", "version"]),
        ({"ratings": rating(source={"line": 0})}, ["line", "1"]),
        ({"ratings": rating(source=None)}, ["source"]),
        ({"ratings": ["9.8"]}, ["ratings 第 1 项", "对象"]),
        ({"catagory": "x"}, ["catagory", "category"]),
        ({"source_key": "demo:1"}, ["source_key", "VA:"]),
        ({"submission_status": "submitted"}, ["submission_basis", "submission_note"]),
        ({"submission_status": "submitted", "submission_basis": "platform_receipt",
          "submission_note": "n"}, ["evidence", "type"]),
        ({"assigned_identifiers": ["CVE-2020-0001"],
          "reference_cases": [{"identifier": "CVE-2020-0001", "source": {}}]},
         ["reference_cases", "assigned_identifiers"]),
    ],
)
def test_errors_name_field_problem_and_allowed_values(ready, ws, change, expected):
    path, document = ready
    document["case"] |= change
    save(path, document)
    message = refused(path, ws)
    for text in expected:
        assert text in message


def test_all_field_errors_are_listed_on_their_own_lines(ready, ws):
    path, document = ready
    document["case"] |= {"purpose": "fun", "cwe": ["CWE-1", "x"]}
    del document["case"]["summary"]
    save(path, document)
    lines = refused(path, ws).splitlines()
    assert len(lines) == 4 and lines[0] == "登记未完成："
    assert any("purpose" in line for line in lines)
    assert any("cwe 第 2 项" in line for line in lines)
    assert any("summary" in line and "缺少" in line for line in lines)


def test_bad_hash_and_missing_primary_report(ready, ws):
    path, document = ready
    ref = document["case"]["materials"][0]
    good = ref["sha256"]
    ref["sha256"] = good[:-1]
    save(path, document)
    message = refused(path, ws)
    assert "materials 第 1 项" in message and "64" in message
    ref |= {"sha256": good, "role": "report"}
    save(path, document)
    assert "primary_report" in refused(path, ws)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ('{"schema": "vulnarc-case-intake-v1",\n "case": {},\n}', ["行", "逗号"]),
        ("[]", ["对象"]),
        ("3", ["对象"]),
        ("null", ["对象"]),
        ('{"schema": "vulnarc-case-intake-v1"}', ["case"]),
        ('{"schema": "v9", "case": {}}', ["schema", "vulnarc-case-intake-v1"]),
        ('{"schema": "vulnarc-case-intake-v1", "case": []}', ["case", "对象"]),
        ('{"schema": "vulnarc-case-intake-v1", "case": {}, "cwe": []}', ["cwe"]),
        ('{"schema": "vulnarc-case-intake-v1", "case": {"cwe": ["CWE-1"], "cwe": []}}',
         ["cwe", "重复"]),
        ("", ["JSON"]),
    ],
)
def test_broken_documents_are_explained(tmp_path, ws, content, expected):
    path = tmp_path / "broken.json"
    path.write_text(content, encoding="utf-8")
    message = refused(path, ws)
    for text in expected:
        assert text in message


def test_report_missing_file_and_wrong_encoding(tmp_path, ws):
    report = write_report(tmp_path)
    assert "va init" in refused(report, ws)
    assert "找不到" in refused(tmp_path / "absent.json", ws)
    latin = tmp_path / "latin.json"
    latin.write_bytes(b'{"schema": "\xe9"}')
    assert "UTF-8" in refused(latin, ws)


def test_damaged_record_is_explained_when_shown(ready, ws):
    path, _ = ready
    assert register(path, ws, "--apply").exit_code == 0
    record = ws / "cases/private/VA-2026-0001/metadata.yaml"
    record.write_text(record.read_text().replace("purpose: own_research", "purpose: fun"))
    for command in ("show", "read", "materials"):
        result = va(command, "VA-2026-0001", "--workspace", ws)
        assert result.exit_code == 1 and "purpose" in result.stderr
        assert not RAW_PYDANTIC.search(result.stderr)


def test_model_rules_all_have_a_translation():
    import inspect

    from vulnarc.messages import RULES
    from vulnarc.models import Record, RecordedRating

    raised = [
        text
        for model in (CaseDetails, RecordedRating, Record)
        for text in re.findall(r'raise ValueError\("([^"]+)"\)', inspect.getsource(model))
    ]
    assert raised and set(raised) <= set(RULES)
