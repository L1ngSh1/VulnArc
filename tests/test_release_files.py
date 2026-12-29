"""Release facts stated outside the code; skipped where only the tests are copied."""

import re
import tomllib
from pathlib import Path

import pytest

from vulnarc import __version__

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    not (ROOT / "pyproject.toml").is_file(), reason="needs the source repository"
)
INSTALL = "uv tool install git+https://github.com/L1ngSh1/VulnArc"
GUIDES = ["README.md", "docs/docs-zh/README.md", "docs/installation.md"]


def test_documented_wheel_matches_the_version():
    wheels = re.findall(r"vulnarc-(\d+\.\d+\.\d+)-py3", (ROOT / "docs/installation.md").read_text())
    assert wheels and set(wheels) == {__version__}


@pytest.mark.parametrize("name", GUIDES)
def test_guides_state_platforms_and_one_line_install(name):
    text = (ROOT / name).read_text()
    assert INSTALL in text
    assert "macOS" in text and "Linux" in text and "Windows" in text


def test_license_is_the_full_text():
    text = (ROOT / "LICENSE").read_text()
    assert len(text) > 11000
    for part in ["TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION",
                 "9. Accepting Warranty or Additional Liability", "END OF TERMS AND CONDITIONS",
                 "Copyright 2026 VulnArc contributors"]:
        assert part in text
    assert "[yyyy]" not in text


def test_private_cases_and_tool_data_are_ignored():
    ignored = (ROOT / ".gitignore").read_text().splitlines()
    assert {"cases/private/", ".vulnarc/"} <= set(ignored)


def test_typer_lower_bound_excludes_unusable_releases():
    """0.12-0.15.3 fail on --help; 0.16-0.17.4 crash when --workspace is left out."""
    dependencies = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    bound = next(re.search(r">=([\d.]+)", d)[1] for d in dependencies if d.startswith("typer"))
    assert tuple(map(int, bound.split("."))) >= (0, 17, 5)
