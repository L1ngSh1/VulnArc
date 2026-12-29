"""Local YAML storage with exclusive creation, optimistic updates and guarded recovery."""

import fcntl
import hashlib
import json
import os
import re
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import yaml
from pydantic import ValidationError

from .materials import material_problem, verify_case_materials
from .messages import validation_problems
from .models import Experiment, Finding, Hypothesis, Pattern, PublicCase, Report, Target, VACase

MODELS = {
    "target": Target,
    "hypothesis": Hypothesis,
    "finding": Finding,
    "public_case": PublicCase,
    "experiment": Experiment,
    "pattern": Pattern,
    "report": Report,
    "va_case": VACase,
}
TOOL_DIR = ".vulnarc"
IGNORED = {".git", ".venv", ".codex-transaction", TOOL_DIR}
PRIVATE_CASES = ("cases", "private")
VA_ID = re.compile(r"VA-[0-9]{4}-[0-9]{4,}")
VA_IDENTITY = ("source_key", "created_at", "intake_sha256")
RECORD_ERRORS = (ValueError, yaml.YAMLError, OSError)


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def load_yaml(path: Path) -> dict[str, Any]:
    return decode_yaml(path.read_bytes())


def decode_yaml(content: bytes) -> dict[str, Any]:
    data = yaml.safe_load(content)
    if not isinstance(data, dict):
        raise ValueError("metadata root must be a mapping")
    return data


def yaml_bytes(data: dict[str, Any]) -> bytes:
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True).encode("utf-8")


def atomic_write(path: Path, content: bytes) -> None:
    """Prepare a same-directory temporary file; failure never truncates the destination."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".metadata-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def dump_yaml(path: Path, data: dict[str, Any]) -> None:
    """Atomic low-level serialization; CLI writes use create_record/update_record."""
    atomic_write(path, yaml_bytes(data))


def contained(workspace: Path, path: Path) -> Path:
    root = workspace.resolve()
    absolute = path.absolute()
    try:
        relative = absolute.relative_to(workspace.absolute())
    except ValueError:
        try:
            relative = absolute.relative_to(root)
        except ValueError as exc:
            raise ValueError("path escapes workspace") from exc
    current = root
    for part in relative.parts:
        if part in {"..", "."}:
            raise ValueError("path escapes workspace")
        current /= part
        if current.is_symlink():
            raise ValueError(f"symlink is not a writable record path: {current}")
    if not current.resolve().is_relative_to(root):
        raise ValueError("path escapes workspace")
    return current


@contextmanager
def workspace_lock(workspace: Path):
    workspace = workspace.resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    tools = contained(workspace, workspace / TOOL_DIR)
    tools.mkdir(exist_ok=True)
    lock = contained(workspace, tools / "write.lock")
    with lock.open("a+b") as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def require_workspace(workspace: Path) -> None:
    """A mistyped path must not look like an empty workspace."""
    if not workspace.exists():
        raise ValueError(f"工作区不存在：{workspace}")
    if not workspace.is_dir():
        raise ValueError(f"工作区不是目录：{workspace}")


def metadata_files(workspace: Path) -> list[Path]:
    return sorted(
        p
        for p in workspace.rglob("metadata.yaml")
        if not IGNORED.intersection(p.relative_to(workspace).parts)
    )


def error_reason(exc: Exception) -> str:
    """One line per problem source; parser and model errors otherwise span many lines."""
    if isinstance(exc, ValidationError):
        return "；".join(validation_problems(exc))
    return " ".join(str(exc).split())


def load_all(workspace: Path) -> tuple[list[tuple[Path, dict[str, Any]]], list[str]]:
    """Every readable metadata mapping, plus "path: reason" for each file that is not one."""
    records, unreadable = [], []
    for path in metadata_files(workspace):
        try:
            records.append((path, load_yaml(path)))
        except RECORD_ERRORS as exc:
            unreadable.append(f"{path}: {error_reason(exc)}")
    return records, unreadable


def known_kind(data: dict[str, Any]) -> bool:
    return isinstance(data.get("kind"), str) and data["kind"] in MODELS


def unusable_cases(workspace: Path) -> list[str]:
    """Private case records that cannot be trusted for ID/source uniqueness.

    Only cases/private/<folder>/metadata.yaml is a record position. Files without a known kind
    belong to something else (such as a cloned PoC), unless the folder itself is a VA ID.
    """
    problems = []
    for path in metadata_files(workspace):
        parts = path.relative_to(workspace).parts
        if parts[:2] != PRIVATE_CASES or len(parts) != 4:
            continue
        try:
            data = load_yaml(path)
            if known_kind(data) or VA_ID.fullmatch(parts[2]):
                validate_data(data)
        except RECORD_ERRORS as exc:
            problems.append(f"{path}: {error_reason(exc)}")
    return problems


def belongs_to(workspace: Path, path: Path, data: dict[str, Any], kind: str) -> bool:
    """Whether a readable file is this kind of record, including one whose kind is damaged."""
    if known_kind(data):
        return data["kind"] == kind
    parts = path.relative_to(workspace).parts
    if kind == "va_case":
        return parts[:-2] == PRIVATE_CASES and bool(VA_ID.fullmatch(parts[-2]))
    return kind == "report" and parts[:-2] == ("reports",)


def load_records(workspace: Path, kind: str | None = None) -> tuple[list[Any], list[str]]:
    """Valid records in path order, plus "path: reason" for each damaged file.

    With a kind, readable files of another kind are left out; a file that cannot be read is
    always reported, because its kind is unknown.
    """
    require_workspace(workspace)
    records, problems = [], []
    for path in metadata_files(workspace):
        try:
            data = load_yaml(path)
            if kind is None or belongs_to(workspace, path, data, kind):
                records.append(validate_data(data))
        except RECORD_ERRORS as exc:
            problems.append(f"{path}: {error_reason(exc)}")
    return records, problems


def refuse_unreadable(problems: list[str]) -> None:
    if problems:
        raise ValueError("unreadable record blocks this write: " + " | ".join(problems))


def require_readable(workspace: Path, kind: str | None) -> None:
    """A new VA case depends on private cases only; other kinds need every file readable."""
    refuse_unreadable(
        unusable_cases(workspace) if kind == "va_case" else load_all(workspace)[1]
    )


def validate_data(data: dict[str, Any]):
    kind = data.get("kind")
    if not known_kind(data):
        raise ValueError(f"unknown record kind: {kind!r}")
    return MODELS[kind].model_validate(data)


def parse_record(path: Path):
    return validate_data(load_yaml(path))


def next_va_number(workspace: Path, year: str) -> tuple[Path, dict[str, int], int]:
    """Read-only: the ledger, its values and the number the next VA case would receive."""
    if not re.fullmatch(r"[0-9]{4}", year):
        raise ValueError("VA year must be four digits")
    ledger = contained(workspace, workspace / TOOL_DIR / "va-sequence.json")
    try:
        values = json.loads(ledger.read_text()) if ledger.exists() else {}
        last = int(values.get(year, 0))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"unreadable VA sequence ledger {ledger}: {exc}") from exc
    stem = f"VA-{year}-"
    names = [str(data.get("id", "")) for _, data in load_all(workspace)[0]]
    folder = workspace.joinpath(*PRIVATE_CASES)
    names += [p.name for p in folder.iterdir()] if folder.is_dir() else []
    used = [int(n[len(stem) :]) for n in names if VA_ID.fullmatch(n) and n.startswith(stem)]
    return ledger, values, max([last, *used]) + 1


def next_id(workspace: Path, prefix: str, target: str) -> str:
    if prefix == "VA":
        ledger, values, number = next_va_number(workspace, target)
        values[target] = number
        # Reservations survive a failed write/deletion; gaps are allowed, reuse is not.
        atomic_write(ledger, (json.dumps(values, sort_keys=True) + "\n").encode())
        return f"VA-{target}-{number:04d}"
    component = re.sub(r"[^A-Z0-9]+", "-", target.upper()).strip("-") or "LOCAL"
    stem = f"{prefix}-{component}-"
    used = []
    for _, data in load_all(workspace)[0]:
        value = str(data.get("id", ""))
        if value.startswith(stem) and value[len(stem) :].isdigit():
            used.append(int(value[len(stem) :]))
    return f"{stem}{max(used, default=0) + 1:03d}"


def external_key(data: dict[str, Any]) -> tuple[str, str] | None:
    if data.get("kind") == "report" and data.get("channel") and data.get("external_id"):
        return data["channel"].strip().casefold(), data["external_id"].strip().casefold()
    return None


def check_unique(workspace: Path, data: dict[str, Any], exclude: Path | None = None) -> None:
    for path, old in load_all(workspace)[0]:
        if exclude is not None and path.resolve() == exclude.resolve():
            continue
        if old.get("id") == data["id"]:
            raise ValueError(f"duplicate id {data['id']}; existing record: {path}")
        if external_key(data) and external_key(data) == external_key(old):
            raise ValueError(f"duplicate external identifier; link existing report {old['id']}")
        if data.get("source_key") and data.get("source_key") == old.get("source_key"):
            raise ValueError(f"duplicate source key; existing report {old['id']}")


def create_record(
    workspace: Path,
    folder: str,
    data: dict[str, Any],
    bodies: dict[str, str],
    *,
    prefix: str | None = None,
    target: str = "LOCAL",
    body_factory=None,
) -> Path:
    workspace = workspace.resolve()
    data = dict(data)
    # Explicit IDs and invalid fields are rejected before preparing any formal directory.
    if data.get("id") is not None:
        validate_data(data)
    with workspace_lock(workspace):
        require_readable(workspace, data.get("kind"))
        if data.get("id") is None:
            data["id"] = next_id(workspace, prefix or "REC", target)
        validate_data(data)
        check_unique(workspace, data)
        directory = contained(workspace, workspace / folder / data["id"])
        if directory.exists():
            raise ValueError(f"record directory already exists: {directory}")
        if body_factory is not None:
            bodies = body_factory(data)
        staging = contained(workspace, workspace / TOOL_DIR / "staging")
        staging.mkdir(exist_ok=True)
        temporary = Path(tempfile.mkdtemp(dir=staging))
        try:
            for name, text in bodies.items():
                if Path(name).name != name or name == "metadata.yaml":
                    raise ValueError("body filename must be a simple non-metadata filename")
                (temporary / name).write_text(text, encoding="utf-8")
            (temporary / "metadata.yaml").write_bytes(yaml_bytes(data))
            directory.parent.mkdir(parents=True, exist_ok=True)
            os.rename(temporary, directory)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
        return directory


def find_record(workspace: Path, record_id: str) -> tuple[Path, dict[str, Any]]:
    require_workspace(workspace)
    records, unreadable = load_all(workspace)
    matches = [(path, data) for path, data in records if data.get("id") == record_id]
    if len(matches) > 1:
        raise ValueError(f"duplicate id {record_id}; repair ambiguity before updating")
    if not matches:
        hint = "; unreadable: " + " | ".join(unreadable) if unreadable else ""
        raise FileNotFoundError(f"record not found: {record_id}{hint}")
    return matches[0]


def read_for_update(workspace: Path, record_id: str) -> tuple[Path, dict[str, Any], str]:
    path, _ = find_record(workspace, record_id)
    path = contained(workspace, path)
    content = path.read_bytes()
    data = decode_yaml(content)
    if data.get("id") != record_id:
        raise ValueError("external edit conflict: record id changed during read")
    return path, data, digest(content)


def _replace_with_backup(workspace: Path, path: Path, content: bytes, fingerprint: str) -> Path:
    current = path.read_bytes()
    if digest(current) != fingerprint:
        raise ValueError("external edit conflict: metadata changed since it was read")
    backup = contained(workspace, workspace / TOOL_DIR / "backups" / uuid4().hex)
    backup.mkdir(parents=True)
    (backup / "before.bin").write_bytes(current)
    manifest = {
        "path": str(path.relative_to(workspace)),
        "before": digest(current),
        "after": digest(content),
    }
    (backup / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    if digest(path.read_bytes()) != fingerprint:
        raise ValueError("external edit conflict: metadata changed during write preparation")
    atomic_write(path, content)
    return backup


def update_record(workspace: Path, path: Path, data: dict[str, Any], fingerprint: str) -> Path:
    path = contained(workspace, path)
    workspace = workspace.resolve()
    validate_data(data)
    with workspace_lock(workspace):
        old = load_yaml(path)
        if old.get("id") != data["id"]:
            raise ValueError("record id is immutable")
        old_history = old.get("history", [])
        if data.get("history", [])[: len(old_history)] != old_history:
            raise ValueError("history is append-only; add a correction event")
        if old.get("kind") == "va_case":
            # A fixed identity cannot create a duplicate, so other files need not be readable.
            if any(old.get(k) != data.get(k) for k in ("kind", *VA_IDENTITY)):
                raise ValueError("VA case identity fields are immutable")
        else:
            require_readable(workspace, data["kind"])
            check_unique(workspace, data, exclude=path)
        return _replace_with_backup(workspace, path, yaml_bytes(data), fingerprint)


def restore_backup(workspace: Path, backup_id: str) -> Path:
    require_workspace(workspace)
    workspace = workspace.resolve()
    if len(backup_id) != 32 or any(c not in "0123456789abcdef" for c in backup_id):
        raise ValueError("invalid backup id")
    with workspace_lock(workspace):
        backup = contained(workspace, workspace / TOOL_DIR / "backups" / backup_id)
        manifest = json.loads(contained(workspace, backup / "manifest.json").read_text())
        path = contained(workspace, workspace / manifest["path"])
        content = contained(workspace, backup / "before.bin").read_bytes()
        if digest(content) != manifest["before"]:
            raise ValueError("backup hash mismatch")
        current = path.read_bytes()
        if digest(current) != manifest["after"]:
            raise ValueError("current version differs from this write; recovery aborted")
        restored = decode_yaml(content)
        validate_data(restored)
        old = decode_yaml(current)
        identity = ("id", "kind", *VA_IDENTITY)
        if restored["kind"] != "va_case" or any(old.get(k) != restored.get(k) for k in identity):
            require_readable(workspace, restored["kind"])
            check_unique(workspace, restored, exclude=path)
        _replace_with_backup(workspace, path, content, manifest["after"])
        return path


def validate_workspace(workspace: Path) -> list[str]:
    errors: list[str] = []
    seen: dict[str, Path] = {}
    external_seen = {}
    sources_seen = {}
    for path in metadata_files(workspace):
        try:
            contained(workspace, path)
            record = parse_record(path)
            if record.id in seen:
                errors.append(f"{path}: duplicate id {record.id} (also {seen[record.id]})")
            seen[record.id] = path
            if isinstance(record, VACase):
                verify_case_materials(record)
                for name in ("case.md", "materials.md", "timeline.md", "learning.md"):
                    if not (path.parent / name).is_file():
                        errors.append(f"{path}: missing case document {name}")
                if record.source_key in sources_seen:
                    errors.append(f"{path}: duplicate VA source key")
                sources_seen[record.source_key] = path
            if isinstance(record, Report):
                key = external_key(load_yaml(path))
                if key and key in external_seen:
                    errors.append(
                        f"{path}: duplicate external identifier (also {external_seen[key]})"
                    )
                if key:
                    external_seen[key] = path
                if record.source_key and record.source_key in sources_seen:
                    errors.append(f"{path}: duplicate source key")
                if record.source_key:
                    sources_seen[record.source_key] = path
                materials = list(record.related_documents)
                if record.original_report:
                    materials.append(record.original_report)
                # Legacy reports permit relative paths and optional hashes.
                messages = {
                    "missing": "missing material",
                    "hash": "hash mismatch for",
                    "line": "evidence line out of range",
                }
                for ref in materials:
                    problem = material_problem(ref.path, ref.sha256, workspace=workspace)
                    if problem:
                        errors.append(f"{path}: {messages[problem]} {ref.path}")
                for evidence in (
                    record.submission_evidence
                    + record.status_evidence
                    + [e for event in record.history for e in event.evidence]
                ):
                    if evidence.path:
                        problem = material_problem(
                            evidence.path, evidence.sha256, evidence.line, workspace=workspace
                        )
                        if problem:
                            errors.append(f"{path}: {messages[problem]} {evidence.path}")
            if path.relative_to(workspace).parts[:2] == ("cases", "public") and not isinstance(
                record, PublicCase
            ):
                errors.append(f"{path}: cases/public accepts public_case records only")
        except RECORD_ERRORS as exc:
            errors.append(f"{path}: {error_reason(exc)}")
    for record_id, path in seen.items():
        try:
            record = parse_record(path)
            references = []
            if isinstance(record, Finding):
                references.append(record.hypothesis)
            if isinstance(record, Report):
                references.extend(record.research_refs)
            if isinstance(record, Pattern):
                references.extend(record.cases)
            for reference in references:
                if reference != record_id and reference not in seen:
                    errors.append(f"{path}: unresolved reference {reference}")
        except RECORD_ERRORS:
            continue
    return errors
