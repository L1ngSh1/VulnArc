"""Updating, relinking and isolated registration; synthetic material only."""

import json
import re
import shutil

import pytest
from typer.testing import CliRunner

from vulnarc import compat
from vulnarc.cli import app
from vulnarc.storage import decode_yaml, digest, dump_yaml, load_yaml, validate_workspace

runner = CliRunner()
REPORT = "# Synthetic report\nintro\nCWE line\nscore line\nend\n"


@pytest.fixture(autouse=True)
def fixed_year(monkeypatch):
    monkeypatch.setattr("vulnarc.va.local_year", lambda: "2026")


@pytest.fixture
def ws(tmp_path):
    return tmp_path / "private workspace"


def manifest(tmp_path, name, **overrides):
    """One report cited from every place that repeats its path and hash."""
    folder = tmp_path / "originals" / name
    folder.mkdir(parents=True, exist_ok=True)
    report = folder / "report.md"
    report.write_text(REPORT, encoding="utf-8")
    poc = folder / "poc.txt"
    poc.write_text(f"inert {name}\n", encoding="utf-8")

    def proof(line):
        return {"type": "existing_report", "path": str(report),
                "sha256": digest(report.read_bytes()), "line": line}

    case = {
        "project": name, "title": f"{name} archive", "purpose": "own_research",
        "source_key": f"VA:{name}:1", "category": "archive", "summary": "Synthetic.",
        "materials": [
            {"role": "primary_report", "label": "report", "path": str(report),
             "sha256": digest(report.read_bytes())},
            {"role": "poc", "label": "poc", "path": str(poc), "sha256": digest(poc.read_bytes())},
        ],
        "evidence": [proof(3)],
        "ratings": [{"version": "3.1", "score": 5.0, "vector": "CVSS:3.1/AV:N",
                     "attribution": "reporter", "source": proof(4)}],
        "reference_cases": [{"identifier": "CVE-2020-0001", "source": proof(None)}],
    } | overrides
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps({"schema": "vulnarc-case-intake-v1", "case": case}))
    return path, report


def va(ws, *args):
    return runner.invoke(app, ["va", *map(str, args), "--workspace", str(ws)])


def register(tmp_path, ws, name, **overrides):
    intake, report = manifest(tmp_path, name, **overrides)
    result = va(ws, "register", intake, "--apply")
    assert result.exit_code == 0, result.output
    record_id = re.findall(r"VA-2026-\d{4}", result.stdout)[0]
    return record_id, report, intake


def metadata(ws, record_id):
    return ws / "cases/private" / record_id / "metadata.yaml"


def files(root):
    return {str(p): (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
            for p in root.rglob("*")}


def backup_id(result):
    return re.findall(r"备份[：:]\s*([0-9a-f]{32})", result.stdout)


# --- va update: changed originals -------------------------------------------------------------


def test_typo_fix_is_recovered_by_one_command_and_restorable(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    path = metadata(ws, record_id)
    original = path.read_bytes()
    report.write_text(REPORT.replace("intro", "introduction"), encoding="utf-8")
    assert va(ws, "read", record_id).exit_code == 1
    assert va(ws, "check").exit_code == 1

    result = va(ws, "update", record_id, "--apply")
    assert result.exit_code == 0, result.output
    assert va(ws, "read", record_id).stdout == report.read_text()
    assert va(ws, "check").exit_code == 0

    data, before = load_yaml(path), decode_yaml(original)
    current = digest(report.read_bytes())
    refs = [data["materials"][0], data["evidence"][0], data["ratings"][0]["source"],
            data["reference_cases"][0]["source"]]
    assert {ref["sha256"] for ref in refs} == {current}
    assert data["materials"][1] == before["materials"][1]
    assert data["history"][:-1] == before["history"]
    changes = data["history"][-1]["changes"]
    assert set(changes) == {"materials", "evidence", "ratings", "reference_cases"}
    assert changes["evidence"]["before"][0]["sha256"] == digest(REPORT.encode())
    assert changes["evidence"]["after"][0]["sha256"] == current
    for field in ("id", "source_key", "created_at", "intake_sha256"):
        assert data[field] == before[field]

    [backup] = backup_id(result)
    restored = runner.invoke(app, ["restore", backup, "--workspace", str(ws)])
    assert restored.exit_code == 0, restored.output
    assert path.read_bytes() == original


def test_update_preview_is_zero_write_and_shows_current_cited_lines(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    report.write_text("# Synthetic report\ninserted \x1b[31m\nintro\nCWE line\nscore line\nend\n")
    before = files(tmp_path)
    result = va(ws, "update", record_id)
    assert result.exit_code == 0, result.output
    assert files(tmp_path) == before
    assert "--apply" in result.stdout and str(report) in result.stdout
    assert re.search(r"\[1\].*第 3 行.*intro", result.stdout)
    assert re.search(r"\[2\].*第 4 行.*CWE line", result.stdout)
    assert "4 处" in result.stdout
    assert "\x1b" not in result.output
    assert backup_id(result) == []


def test_shifted_lines_can_be_corrected_with_the_same_command(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    report.write_text("inserted\n" + REPORT)
    result = va(ws, "update", record_id, "--line", "1=4", "--line", "2=5", "--apply")
    assert result.exit_code == 0, result.output
    data = load_yaml(metadata(ws, record_id))
    assert data["evidence"][0]["line"] == 4 and data["ratings"][0]["source"]["line"] == 5
    assert "CWE line" in result.stdout and "score line" in result.stdout
    assert va(ws, "check").exit_code == 0


def test_line_beyond_the_end_is_refused_until_corrected(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    report.write_text("# Synthetic report\nCWE line\nscore line\n")
    before = files(ws)
    for extra in ([], ["--apply"]):
        result = va(ws, "update", record_id, *extra)
        assert result.exit_code == 1
        assert "[2]" in result.stderr and "--line" in result.stderr
    assert files(ws) == before
    assert va(ws, "update", record_id, "--line", "2=3", "--apply").exit_code == 0
    assert va(ws, "check").exit_code == 0


@pytest.mark.parametrize("value", ["1", "x=1", "0=1", "4=1", "1=0", "1=99", "3=x"])
def test_bad_line_corrections(tmp_path, ws, value):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    before = files(ws)
    result = va(ws, "update", record_id, "--line", value, "--apply")
    assert result.exit_code in {1, 2} and "更新未完成" in result.stderr
    assert files(ws) == before


def test_partly_hand_edited_hashes_are_brought_together(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    report.write_text(REPORT + "more\n")
    path = metadata(ws, record_id)
    data = load_yaml(path)
    data["materials"][0]["sha256"] = digest(report.read_bytes())
    dump_yaml(path, data)
    assert va(ws, "check").exit_code == 1
    assert va(ws, "update", record_id, "--apply").exit_code == 0
    assert va(ws, "check").exit_code == 0


# --- va update: fields and materials ----------------------------------------------------------


def test_status_fields_note_and_date_in_one_event(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    path = metadata(ws, record_id)
    old = load_yaml(path)
    result = va(ws, "update", record_id, "--submission", "submitted", "--status", "triaged",
                "--external-id", "H1-123", "--assign", "cve-2026-12345",
                "--assign", "GHSA-2345-6789-cfgh", "--note", "sent by the user",
                "--date", "2026-12-20", "--apply")
    assert result.exit_code == 0, result.output
    data = load_yaml(path)
    assert data["submission_status"] == "submitted"
    assert data["submission_basis"] == "user_instruction"
    assert data["submission_note"] == "sent by the user"
    assert data["processing_status"] == "triaged"
    assert data["external_report_id"] == "H1-123"
    assert data["assigned_identifiers"] == ["CVE-2026-12345", "GHSA-2345-6789-cfgh"]
    assert len(data["history"]) == len(old["history"]) + 1
    event = data["history"][-1]
    assert event["changes"]["processing_status"] == {"before": "unknown", "after": "triaged"}
    assert event["changes"]["external_report_id"] == {"before": None, "after": "H1-123"}
    assert event["note"] == "sent by the user" and event["date_raw"] == "2026-12-20"
    assert event["actual_at"] is None  # No invented time of day.
    assert data["materials"] == old["materials"]
    assert va(ws, "check").exit_code == 0
    removed = va(ws, "update", record_id, "--unassign", "CVE-2026-12345", "--apply")
    assert removed.exit_code == 0, removed.output
    assert load_yaml(path)["assigned_identifiers"] == ["GHSA-2345-6789-cfgh"]


def test_platform_receipt_needs_and_records_its_file(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    args = ["update", record_id, "--submission", "submitted", "--basis", "platform_receipt",
            "--note", "receipt kept", "--apply"]
    refused = va(ws, *args)
    assert refused.exit_code != 0 and "--evidence" in refused.stderr
    receipt = tmp_path / "receipt.txt"
    receipt.write_text("synthetic receipt\n")
    result = va(ws, *args, "--evidence", receipt)
    assert result.exit_code == 0, result.output
    data = load_yaml(metadata(ws, record_id))
    assert data["evidence"][-1]["type"] == "platform_receipt"
    assert data["evidence"][-1]["path"] == str(receipt.resolve())
    assert data["evidence"][-1]["sha256"] == digest(receipt.read_bytes())
    assert data["history"][-1]["evidence"][0]["path"] == str(receipt.resolve())


def test_submitted_without_a_note_is_refused(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    before = files(ws)
    for extra in ([], ["--apply"]):
        result = va(ws, "update", record_id, "--submission", "submitted", *extra)
        assert result.exit_code != 0 and "--note" in result.stderr
    assert files(ws) == before


def test_add_translation_from_a_relative_path(tmp_path, ws, monkeypatch):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    translation = report.with_name("译文 zh.md")
    translation.write_text("# 译文\n", encoding="utf-8")
    monkeypatch.chdir(report.parent)
    result = va(ws, "update", record_id, "--add", "translation=译文 zh.md", "--apply")
    assert result.exit_code == 0, result.output
    material = load_yaml(metadata(ws, record_id))["materials"][-1]
    assert material == {"path": str(translation.resolve()),
                        "sha256": digest(translation.read_bytes()),
                        "role": "translation", "label": "译文 zh.md"}
    assert va(ws, "read", record_id, "--report", "translation").stdout == "# 译文\n"
    again = va(ws, "update", record_id, "--add", "translation=译文 zh.md", "--apply")
    assert again.exit_code == 1 and "已登记" in again.stderr


@pytest.mark.parametrize("args", [
    [], ["--date", "2026-12-20"], ["--status", "unknown"], ["--add", "translation"],
    ["--add", "=x.md"], ["--add", "translation=missing.md"], ["--status", "not-a-status"],
    ["--assign", "CVE-26-1"], ["--assign", "CVE-2020-0001"], ["--unassign", "CVE-2026-9999"],
    ["--date", "2026-13-40", "--note", "x"], ["--external-id", " "],
    ["--basis", "platform_receipt"], ["--evidence", "missing.md", "--basis", "user_instruction"],
])
def test_empty_or_invalid_updates_write_nothing(tmp_path, ws, args):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    before = files(ws)
    result = va(ws, "update", record_id, *args, "--apply")
    assert result.exit_code in {1, 2}, result.output
    assert not isinstance(result.exception, (ValueError, OSError))
    assert files(ws) == before


def test_missing_original_does_not_block_a_status_change(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    report.with_name("poc.txt").unlink()
    result = va(ws, "update", record_id, "--status", "duplicate", "--apply")
    assert result.exit_code == 0, result.output
    assert "poc.txt" in result.stderr and "relink" in result.stderr
    assert load_yaml(metadata(ws, record_id))["processing_status"] == "duplicate"
    alone = va(ws, "update", record_id, "--apply")
    assert alone.exit_code == 1 and "relink" in alone.stderr


def test_update_leaves_snapshots_notes_and_originals_alone(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    folder = metadata(ws, record_id).parent
    (folder / "learning.md").write_text("handwritten\n")
    report.write_text(REPORT + "more\n")
    kept = {p: p.read_bytes() for p in [*folder.glob("*.md"), *report.parent.iterdir()]}
    assert va(ws, "update", record_id, "--status", "resolved", "--apply").exit_code == 0
    assert {p: p.read_bytes() for p in kept} == kept
    assert "resolved" in va(ws, "show", record_id).stdout


def test_update_is_not_blocked_by_another_broken_case(tmp_path, ws):
    first, _, _ = register(tmp_path, ws, "alpha")
    second, _, _ = register(tmp_path, ws, "beta")
    metadata(ws, second).write_text("kind: [unclosed")
    result = va(ws, "update", first, "--status", "triaged", "--apply")
    assert result.exit_code == 0, result.output
    [backup] = backup_id(result)
    assert runner.invoke(app, ["restore", backup, "-w", str(ws)]).exit_code == 0
    missing = va(ws, "update", second, "--status", "triaged")
    assert missing.exit_code == 1 and str(metadata(ws, second)) in missing.stderr


def test_update_rejects_other_kinds_and_unknown_ids(tmp_path, ws):
    register(tmp_path, ws, "alpha")
    data = {"kind": "report", "id": "RPT-SYNTH-001", "project": "synthetic", "title": "legacy",
            "created_at": "2026-01-01T00:00:00Z"}
    dump_yaml(ws / "reports/RPT-SYNTH-001/metadata.yaml", data)
    for record_id in ("RPT-SYNTH-001", "VA-2026-0099"):
        result = va(ws, "update", record_id, "--note", "x", "--apply")
        assert result.exit_code == 1 and record_id in result.stderr


@pytest.mark.parametrize("field", ["source_key", "created_at", "intake_sha256"])
def test_storage_refuses_to_change_case_identity(tmp_path, ws, field):
    from vulnarc.storage import read_for_update, update_record

    record_id, _, _ = register(tmp_path, ws, "alpha")
    path, data, fingerprint = read_for_update(ws, record_id)
    data[field] = {"source_key": "VA:other:1", "created_at": "2020-01-01T00:00:00+00:00",
                   "intake_sha256": "0" * 64}[field]
    with pytest.raises(ValueError, match="immutable"):
        update_record(ws, path, data, fingerprint)


# --- va relink --------------------------------------------------------------------------------


def test_relink_moves_matching_files_and_lists_the_rest(tmp_path, ws):
    first, _, _ = register(tmp_path, ws, "alpha")
    second, _, _ = register(tmp_path, ws, "beta")
    old, new = tmp_path / "originals", tmp_path / "moved 位置"
    old.rename(new)
    (new / "beta/poc.txt").write_text("changed while moving\n")
    originals = {metadata(ws, i): metadata(ws, i).read_bytes() for i in (first, second)}
    before = files(tmp_path)

    preview = va(ws, "relink", old, new)
    assert preview.exit_code == 0, preview.output
    assert files(tmp_path) == before
    assert first in preview.stdout and second in preview.stdout and "--apply" in preview.stdout
    assert str(new / "beta/poc.txt") in preview.stderr and "不一致" in preview.stderr

    result = va(ws, "relink", old, new, "--apply")
    assert result.exit_code == 0, result.output
    data = load_yaml(metadata(ws, first))
    refs = [*data["materials"], data["evidence"][0], data["ratings"][0]["source"],
            data["reference_cases"][0]["source"]]
    assert all(ref["path"].startswith(str(new)) for ref in refs)
    assert set(data["history"][-1]["changes"]) == {
        "materials", "evidence", "ratings", "reference_cases"}
    assert load_yaml(metadata(ws, second))["materials"][1]["path"] == str(old / "beta/poc.txt")
    assert va(ws, "read", second).exit_code == 0
    assert [e for e in validate_workspace(ws) if first in e] == []

    backups = backup_id(result)
    assert len(backups) == 2
    for backup in backups:
        assert runner.invoke(app, ["restore", backup, "-w", str(ws)]).exit_code == 0
    assert {p: p.read_bytes() for p in originals} == originals


def test_relink_matches_whole_path_components_and_single_files(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    sibling, _, _ = register(tmp_path, ws, "alpha-two")
    target = tmp_path / "renamed.md"
    report.rename(target)
    assert va(ws, "relink", str(report)[:-1], target).exit_code == 1
    untouched = metadata(ws, sibling).read_bytes()
    shutil.move(report.parent, tmp_path / "elsewhere")
    assert va(ws, "relink", report, target, "--apply").exit_code == 0
    result = va(ws, "relink", report.parent, tmp_path / "elsewhere", "--apply")
    assert result.exit_code == 0, result.output
    assert metadata(ws, sibling).read_bytes() == untouched
    assert va(ws, "check").exit_code == 0
    assert load_yaml(metadata(ws, record_id))["materials"][0]["path"] == str(target)


def test_relink_without_a_match_or_target_changes_nothing(tmp_path, ws):
    register(tmp_path, ws, "alpha")
    before = files(ws)
    for old, new in [(tmp_path / "unrelated", tmp_path / "x"),
                     (tmp_path / "originals", tmp_path / "not-there"),
                     (tmp_path / "originals", tmp_path / "originals")]:
        result = va(ws, "relink", old, new, "--apply")
        assert result.exit_code in {1, 2} and result.stderr.strip()
    assert files(ws) == before


def test_relink_continues_past_unreadable_records(tmp_path, ws):
    first, _, _ = register(tmp_path, ws, "alpha")
    second, _, _ = register(tmp_path, ws, "beta")
    metadata(ws, second).write_text("not a mapping")
    (tmp_path / "originals").rename(tmp_path / "moved")
    result = va(ws, "relink", tmp_path / "originals", tmp_path / "moved", "--apply")
    assert result.exit_code == 0, result.output
    assert str(metadata(ws, second)) in result.stderr
    assert va(ws, "read", first).exit_code == 0


# --- va register: only related problems block it ----------------------------------------------


@pytest.mark.parametrize("damage", ["changed", "missing", "document"])
def test_other_cases_only_warn(tmp_path, ws, damage):
    first, report, _ = register(tmp_path, ws, "alpha")
    if damage == "changed":
        report.write_text("changed\n")
    elif damage == "missing":
        shutil.rmtree(report.parent)
    else:
        metadata(ws, first).with_name("case.md").unlink()
    intake, _ = manifest(tmp_path, "beta")
    before = files(ws)
    preview = va(ws, "register", intake)
    assert preview.exit_code == 0, preview.output
    assert files(ws) == before
    assert first in preview.stderr and "警告" in preview.stderr
    result = va(ws, "register", intake, "--apply")
    assert result.exit_code == 0, result.output
    assert first in result.stderr and first not in result.stdout
    assert va(ws, "read", "VA-2026-0002").exit_code == 0


BROKEN = {
    "syntax": "kind: [unclosed",
    "scalar": "just text",
    "no kind": "title: lost\n",
    "invalid case": "kind: va_case\nid: VA-2026-0001\n",
    "binary": "\x00\x01",
}


@pytest.mark.parametrize("content", BROKEN.values(), ids=BROKEN.keys())
def test_unusable_private_case_blocks_and_is_named(tmp_path, ws, content):
    first, _, _ = register(tmp_path, ws, "alpha")
    metadata(ws, first).write_text(content)
    ledger = (ws / ".vulnarc/va-sequence.json").read_bytes()
    intake, _ = manifest(tmp_path, "beta")
    for extra in ([], ["--apply"]):
        result = va(ws, "register", intake, *extra)
        assert result.exit_code == 1
        assert str(metadata(ws, first)) in result.stderr
        assert isinstance(result.exception, SystemExit)
    assert (ws / ".vulnarc/va-sequence.json").read_bytes() == ledger


FOREIGN = {
    "no kind": "name: chart\n",
    "other kind": "kind: ConfigMap\nid: 7\n",
    "odd kind": "kind: [a]\nid: [b]\n",
    "template": "{{ template }}: {% x %}\n",
    "scalar": "text\n",
}


@pytest.mark.parametrize("folder", ["targets/clone", "cases/private/VA-2026-0001/poc"])
@pytest.mark.parametrize("content", FOREIGN.values(), ids=FOREIGN.keys())
def test_foreign_metadata_only_warns(tmp_path, ws, folder, content):
    first, _, _ = register(tmp_path, ws, "alpha")
    foreign = ws / folder / "metadata.yaml"
    foreign.parent.mkdir(parents=True)
    foreign.write_text(content)
    intake, _ = manifest(tmp_path, "beta")
    for extra in ([], ["--apply"]):
        result = va(ws, "register", intake, *extra)
        assert result.exit_code == 0, result.output
        assert str(foreign) in result.stderr
    assert va(ws, "show", first).exit_code == 0
    assert va(ws, "update", first, "--status", "triaged", "--apply").exit_code == 0


def test_preview_and_apply_refuse_the_same_registrations(tmp_path, ws):
    record_id, _, intake = register(tmp_path, ws, "alpha")
    changed = json.loads(intake.read_text())
    changed["case"]["title"] = "different"
    conflict = tmp_path / "conflict.json"
    conflict.write_text(json.dumps(changed))
    before = files(ws)
    for extra in ([], ["--apply"]):
        result = va(ws, "register", conflict, *extra)
        assert result.exit_code == 1
        assert record_id in result.stderr and "va update" in result.stderr
    assert files(ws) == before

    other, _ = manifest(tmp_path, "beta")
    (ws / ".vulnarc/va-sequence.json").write_text("{broken")
    for extra in ([], ["--apply"]):
        result = va(ws, "register", other, *extra)
        assert result.exit_code == 1 and "va-sequence.json" in result.stderr

    occupied = tmp_path / "a file"
    occupied.write_text("x")
    for extra in ([], ["--apply"]):
        assert va(occupied, "register", other, *extra).exit_code == 1


def test_preview_of_an_existing_registration_says_so(tmp_path, ws):
    record_id, _, intake = register(tmp_path, ws, "alpha")
    before = files(ws)
    result = va(ws, "register", intake)
    assert result.exit_code == 0 and record_id in result.stdout
    assert files(ws) == before


def test_leftover_case_folder_does_not_break_the_next_number(tmp_path, ws):
    register(tmp_path, ws, "alpha")
    (ws / "cases/private/VA-2026-0002").mkdir()
    intake, _ = manifest(tmp_path, "beta")
    assert va(ws, "register", intake).exit_code == 0
    result = va(ws, "register", intake, "--apply")
    assert result.exit_code == 0 and "VA-2026-0003" in result.stdout


@pytest.mark.parametrize("change", ["status", "content", "moved"])
def test_repeating_the_intake_after_an_update_keeps_it(tmp_path, ws, change):
    record_id, report, intake = register(tmp_path, ws, "alpha")
    if change == "status":
        args = ["update", record_id, "--status", "triaged"]
    elif change == "content":
        report.write_text(REPORT + "more\n")
        args = ["update", record_id]
    else:
        (tmp_path / "originals").rename(tmp_path / "moved")
        args = ["relink", tmp_path / "originals", tmp_path / "moved"]
    assert va(ws, *args, "--apply").exit_code == 0
    before = files(ws)
    result = va(ws, "register", intake, "--apply")
    assert result.exit_code == 0, result.output
    assert record_id in result.stdout and "未重复分配" in result.stdout
    assert files(ws) == before


def test_repeating_the_intake_with_an_unrefreshed_original_points_to_update(tmp_path, ws):
    record_id, report, intake = register(tmp_path, ws, "alpha")
    report.write_text("changed\n")
    result = va(ws, "register", intake, "--apply")
    assert result.exit_code == 1
    assert record_id in result.stderr and "va update" in result.stderr


def test_read_failure_points_to_the_repair_commands(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    report.write_text("changed\n")
    result = va(ws, "read", record_id)
    assert result.exit_code == 1 and result.stdout == ""
    assert "va update" in result.stderr and "va relink" in result.stderr


def test_other_record_kinds_stay_strict_and_name_the_file(tmp_path):
    broken = tmp_path / "reports/RPT-X-001/metadata.yaml"
    broken.parent.mkdir(parents=True)
    broken.write_text("kind: [unclosed")
    result = runner.invoke(app, ["new", "hypothesis", "-w", str(tmp_path), "--target", "t",
                                 "--title", "x", "--origin", "human", "--security-boundary", "a"])
    assert result.exit_code == 1 and str(broken) in result.stderr


@pytest.mark.parametrize("command", ["update", "relink"])
def test_shortcut_injects_the_workspace(monkeypatch, command):
    received = {}
    monkeypatch.setenv("VULNARC_WORKSPACE", "/environment")
    monkeypatch.setattr("sys.argv", ["va", command, "x"])
    monkeypatch.setattr(compat, "app", lambda **kw: received.update(kw))
    compat.main()
    assert received["args"] == ["va", command, "x", "--workspace", "/environment"]


def test_status_receipt_does_not_change_the_submission_basis(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    receipt = tmp_path / "triage.bin"
    receipt.write_bytes(b"\x00\xff synthetic")
    result = va(ws, "update", record_id, "--status", "triaged", "--basis", "platform_receipt",
                "--evidence", receipt, "--apply")
    assert result.exit_code == 0, result.output
    data = load_yaml(metadata(ws, record_id))
    assert (data["submission_status"], data["submission_basis"]) == ("unknown", "unknown")
    assert data["evidence"][-1]["type"] == "platform_receipt"
    receipt.write_bytes(b"\x00\xff replaced")
    assert va(ws, "update", record_id, "--apply").exit_code == 0
    assert va(ws, "check").exit_code == 0


def test_same_file_through_a_symlink_is_not_added_twice(tmp_path, ws):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    alias = tmp_path / "alias"
    alias.symlink_to(report.parent)
    path = metadata(ws, record_id)
    data = load_yaml(path)
    data["materials"][1]["path"] = str(alias / "poc.txt")
    dump_yaml(path, data)
    result = va(ws, "update", record_id, "--add", f"poc={report.with_name('poc.txt')}", "--apply")
    assert result.exit_code == 1 and "已登记" in result.stderr


def test_relative_and_symlinked_workspaces(tmp_path, ws, monkeypatch):
    record_id, report, _ = register(tmp_path, ws, "alpha")
    alias = tmp_path / "workspace-alias"
    alias.symlink_to(ws)
    monkeypatch.chdir(tmp_path)
    report.write_text(REPORT + "more\n")
    assert va(ws.name, "update", record_id, "--apply").exit_code == 0
    (tmp_path / "originals").rename(tmp_path / "moved")
    assert va(alias, "relink", "originals", "moved", "--apply").exit_code == 0
    assert va(ws, "check").exit_code == 0


def test_long_warning_lists_state_how_many_are_hidden(tmp_path, ws):
    for number in range(12):
        register(tmp_path, ws, f"case{number}")
    shutil.rmtree(tmp_path / "originals")
    intake, _ = manifest(tmp_path, "beta")
    result = va(ws, "register", intake)
    assert result.exit_code == 0 and "另有 2 条" in result.stderr
