"""The version is quoted by the CLI, the wheel metadata and the changelog, so it has one source.

`rampart/version.py` holds it, `pyproject.toml` reads it through a dynamic attr instead of repeating
it, and the changelog's top released heading is the human record of what shipped. If any of those
drift, a release publishes a number that disagrees with its own notes.
"""

from __future__ import annotations

import re
from pathlib import Path

import rampart
from rampart.version import __version__

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"
CHANGELOG = ROOT / "CHANGELOG.md"


def _top_released_version() -> str:
    text = CHANGELOG.read_text(encoding="utf-8")
    match = re.search(r"^## \[(\d+\.\d+\.\d+)\]", text, re.MULTILINE)
    assert match, "CHANGELOG.md has no released version heading"
    return match.group(1)


def test_the_package_and_the_version_module_agree():
    assert rampart.__version__ == __version__


def test_the_cli_reports_the_same_version():
    # `rampart --version` is what a user pastes into a bug report, so it must be the same string.
    from rampart.cli import build_parser

    action = [a for a in build_parser()._actions if "--version" in (a.option_strings or [])]
    assert action, "the CLI must keep a --version flag"
    assert __version__ in str(action[0].version), f"--version reports {action[0].version!r}"


def test_pyproject_does_not_hardcode_a_second_version():
    text = PYPROJECT.read_text(encoding="utf-8")
    project = text.split("[project]", 1)[1].split("\n[", 1)[0]
    assert 'dynamic = ["version"]' in project, "the version must stay dynamic"
    assert not re.search(r"^version\s*=", project, re.MULTILINE), "pyproject hardcodes a version"
    assert 'version = { attr = "rampart.version.__version__" }' in text, (
        "the build must read rampart.version.__version__"
    )


def test_the_changelog_top_release_is_the_shipped_version():
    assert _top_released_version() == __version__, (
        f"CHANGELOG.md's newest release is {_top_released_version()}, the package says {__version__}"
    )
