"""One damaged file, a missing workspace or a typo never ends in a traceback."""

import pytest
import test_va_update
import yaml
from test_va_update import files, metadata, register
from typer.testing import CliRunner

from vulnarc import compat
from vulnarc.cli import app

ws = test_va_update.ws
fixed_year = test_va_update.fixed_year
runner = CliRunner()
NOW = "2026-01-01T00:00:00Z"
HYPOTHESIS = {
    "kind": "hypothesis", "id": "HYP-DEMO-001", "target": "demo", "title": "synthetic",
    "origin": "human", "status": "hypothesis", "created_at": NOW, "security_boundary": "a -> b",
}
REPORT = {
    "kind": "report", "id": "RPT-DEMO-001", "project": "demo", "title": "synthetic",
    "created_at": NOW,
}


def put(root, folder, data):
    path = root / folder / "metadata.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else yaml.safe_dump(data), encoding="utf-8")
    return path


def run(workspace, *args):
    return runner.invoke(app, [*args, "--workspace", str(workspace)])


def handled(result):
    """No exception other than the exit the command asked for."""
    return result.exception is None or isinstance(result.exception, SystemExit)


# --- damaged files ---------------------------------------------------------------------------


@pytest.fixture
def mixed(tmp_path, ws):
    record_id, _, _ = register(tmp_path, ws, "alpha")
    put(ws, "hypotheses/HYP-DEMO-001", HYPOTHESIS)
    put(ws, "reports/RPT-DEMO-001", REPORT)
    return ws, record_id


LISTS = [
    (("va", "list"), None),
    (("list",), "HYP-DEMO-001"),
    (("stats",), "Hypotheses: 1"),
    (("report", "list"), "RPT-DEMO-001"),
]


@pytest.mark.parametrize("command,expected", LISTS)
@pytest.mark.parametrize("content", ["a: [broken\n", "- list\n", b"\xff\xfe\x00", "a: \x1b[31m\n"])
def test_lists_show_good_records_and_name_the_damaged_file(mixed, command, expected, content):
    ws, record_id = mixed
    broken = put(ws, "cases/private/VA-2026-0009", "")
    broken.write_bytes(content if isinstance(content, bytes) else content.encode())
    before = files(ws)
    result = run(ws, *command)
    assert handled(result), repr(result.exception)
    assert result.exit_code == 1
    assert (expected or record_id) in result.stdout
    assert str(broken) in result.stderr and str(broken) not in result.stdout
    assert "\x1b" not in result.output
    assert files(ws) == before


@pytest.mark.parametrize("command,expected", LISTS)
def test_lists_succeed_without_damage(mixed, command, expected):
    ws, record_id = mixed
    result = run(ws, *command)
    assert result.exit_code == 0 and result.stderr == ""
    assert (expected or record_id) in result.stdout


def test_invalid_case_is_reported_by_va_list_only_where_it_belongs(mixed):
    ws, record_id = mixed
    data = yaml.safe_load(metadata(ws, record_id).read_text())
    bad = put(ws, "cases/private/VA-2026-0002", data | {"id": "VA-2026-0002", "purpose": "fun"})
    result = run(ws, "va", "list")
    assert result.exit_code == 1 and str(bad) in result.stderr and "purpose" in result.stderr
    assert record_id in result.stdout and "共 1 份 VA 案例" in result.stdout
    assert run(ws, "report", "list").exit_code == 0


def test_misspelled_kind_is_not_silently_left_out(mixed):
    ws, record_id = mixed
    case = put(ws, "cases/private/VA-2026-0002", {"kind": "va_cas", "id": "VA-2026-0002"})
    report = put(ws, "reports/RPT-DEMO-002", REPORT | {"id": "RPT-DEMO-002", "kind": "reprot"})
    cases, reports = run(ws, "va", "list"), run(ws, "report", "list")
    assert cases.exit_code == reports.exit_code == 1
    assert str(case) in cases.stderr and str(report) not in cases.stderr
    assert str(report) in reports.stderr and str(case) not in reports.stderr


def test_foreign_metadata_does_not_fail_va_list(mixed):
    ws, record_id = mixed
    put(ws, "cases/private/cloned-poc/chart", {"name": "not a record"})
    assert run(ws, "va", "list").exit_code == 0


@pytest.mark.parametrize("command", ["show", "read", "materials"])
def test_other_cases_open_beside_a_damaged_one(mixed, command):
    ws, record_id = mixed
    put(ws, "cases/private/VA-2026-0009", "a: [broken\n")
    assert run(ws, "va", command, record_id).exit_code == 0


def test_writes_stay_strict_and_name_the_file(mixed):
    ws, _ = mixed
    broken = put(ws, "reports/RPT-DEMO-009", "a: [broken\n")
    before = files(ws)
    result = run(ws, "report", "add", "--project", "demo", "--title", "another")
    assert handled(result), repr(result.exception)
    assert result.exit_code == 1 and str(broken) in result.stderr
    assert files(ws) == before


def test_report_add_still_refuses_beside_an_invalid_record(mixed):
    ws, _ = mixed
    invalid = put(ws, "hypotheses/HYP-DEMO-002", HYPOTHESIS | {"id": "bad id"})
    result = run(ws, "report", "add", "--project", "demo", "--title", "another")
    assert result.exit_code == 1 and str(invalid) in result.stderr
    assert len(list((ws / "reports").iterdir())) == 1


def test_report_list_and_check_escape_controls(mixed):
    ws, record_id = mixed
    put(ws, "reports/RPT-DEMO-001", REPORT | {
        "title": "t\x1b[31m\u202e\nRPT-FAKE-001 | forged", "project": "p\x9b", "channel": "c\u2066",
        "missing_information": ["m\u202e"], "original_report": {"path": "/no\x1b\u202e"},
    })
    listed = run(ws, "report", "list")
    assert listed.exit_code == 0 and len(listed.stdout.splitlines()) == 1
    for result in [listed, run(ws, "va", "check"), run(ws, "validate")]:
        assert not {"\x1b", "\u202e", "\x9b", "\u2066"} & set(result.output)
        assert r"\u202e" in result.output


# --- missing workspace -----------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["missing", "file"])
@pytest.mark.parametrize(
    "command",
    [
        ("va", "list"), ("va", "check"), ("list",), ("validate",), ("stats",), ("report", "list"),
        ("va", "show", "VA-2026-0001"), ("va", "read", "VA-2026-0001"),
        ("va", "materials", "VA-2026-0001"), ("va", "update", "VA-2026-0001"),
        ("va", "relink", "/old", "/new"), ("compare", "EXP-1"), ("report", "show", "RPT-1"),
        ("restore", "0" * 32),
    ],
)
def test_missing_workspace_is_an_error_and_is_not_created(tmp_path, command, kind):
    workspace = tmp_path / "typo"
    if kind == "file":
        workspace.write_text("not a folder")
    result = run(workspace, *command)
    assert handled(result), repr(result.exception)
    assert result.exit_code == 1 and result.stdout == ""
    expected = "工作区不存在" if kind == "missing" else "工作区不是目录"
    assert expected in result.stderr and str(workspace) in result.stderr
    assert workspace.exists() == (kind == "file")


def test_empty_workspace_is_valid(tmp_path):
    for command in [("va", "list"), ("va", "check"), ("list",), ("validate",), ("stats",)]:
        assert run(tmp_path, *command).exit_code == 0


# --- former tracebacks -----------------------------------------------------------------------


@pytest.mark.parametrize("damaged", [False, True])
def test_compare_unknown_id(tmp_path, damaged):
    if damaged:
        put(tmp_path, "x", "a: [broken\n")
    result = run(tmp_path, "compare", "EXP-404")
    assert handled(result), repr(result.exception)
    assert result.exit_code == 1 and "ERROR" in result.stderr and "EXP-404" in result.stderr


def test_compare_invalid_experiment(tmp_path):
    put(tmp_path, "x", {"kind": "experiment", "id": "EXP-1"})
    result = run(tmp_path, "compare", "EXP-1")
    assert handled(result), repr(result.exception)
    assert result.exit_code == 1 and "ERROR" in result.stderr


def hypothesis(workspace, answers):
    return runner.invoke(
        app, ["new", "hypothesis", "--workspace", str(workspace), "--target", "demo", "--title",
              "t", "--security-boundary", "a -> b"], input=answers)


def test_origin_typo_asks_again(tmp_path):
    result = hypothesis(tmp_path, "robot\n AI \n")
    assert result.exit_code == 0, result.output
    for text in ["robot", "human", "ai", "hybrid"]:
        assert text in result.output
    data = yaml.safe_load(next(tmp_path.rglob("metadata.yaml")).read_text())
    assert data["origin"] == "ai"


def test_origin_typo_without_another_answer_stops(tmp_path):
    result = hypothesis(tmp_path, "robot\n")
    assert handled(result), repr(result.exception)
    assert result.exit_code == 1 and not list(tmp_path.rglob("metadata.yaml"))


def test_origin_default_is_unchanged(tmp_path):
    assert hypothesis(tmp_path, "\n").exit_code == 0
    data = yaml.safe_load(next(tmp_path.rglob("metadata.yaml")).read_text())
    assert data["origin"] == "human"


# --- version ---------------------------------------------------------------------------------


def test_version_option():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0 and result.stdout == "vulnarc 0.3.0\n"


def test_version_through_the_shortcut(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["va", "--version"])
    with pytest.raises(SystemExit) as stopped:
        compat.main()
    assert stopped.value.code == 0
    assert capsys.readouterr().out == "vulnarc 0.3.0\n"
