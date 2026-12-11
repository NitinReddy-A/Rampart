"""The docs and the code have to agree, or a reader is right not to trust either.

`docs/COVERAGE.md` is the authoritative coverage claim and says so in its own header, so these
tests hold the other docs to it and hold it to the code: a class cannot be advertised as
oracle-proven unless an oracle is registered for it, an oracle cannot be registered without being
listed, and the class count the docs quote has to be the count the registry actually holds.
"""

from __future__ import annotations

import re
from pathlib import Path

from rampart.validation.registry import ORACLES

ROOT = Path(__file__).resolve().parents[1]
COVERAGE = ROOT / "docs" / "COVERAGE.md"
README = ROOT / "README.md"
POSITIONING = ROOT / "docs" / "POSITIONING.md"

# Proven by execution in the browser engine rather than through the HTTP oracle registry.
BROWSER_PROVEN = {"XSS", "DOM_XSS", "STORED_XSS"}


def _oracle_proven_rows() -> list[list[str]]:
    """The rows of COVERAGE.md's oracle-proven table, split into cells."""
    text = COVERAGE.read_text(encoding="utf-8")
    section = text.split("### oracle-proven", 1)[1].split("\n### ", 1)[0]
    rows = []
    for line in section.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 3 or cells[0] == "Class" or set(cells[0]) <= {"-"}:
            continue
        rows.append(cells)
    return rows


def _vuln_class(cell: str) -> str:
    """The class id from a `vuln_class` cell, ignoring a qualifier such as `SSRF` (in-band)."""
    return re.sub(r"\(.*?\)", "", cell).strip().strip("`").strip()


def test_every_advertised_oracle_proven_class_has_an_oracle():
    missing = []
    for cells in _oracle_proven_rows():
        vuln_class, source = _vuln_class(cells[1]), cells[2]
        if "browser" in source:
            assert (ROOT / "rampart" / "browser" / "engine.py").is_file()
            assert vuln_class in BROWSER_PROVEN, f"{cells[0]} is browser-proven but named {vuln_class}"
            continue
        if vuln_class not in ORACLES:
            missing.append(f"{cells[0]} ({vuln_class})")
    assert not missing, (
        "COVERAGE.md advertises oracle-proven classes with no oracle in "
        "rampart/validation/registry.py: " + ", ".join(missing)
    )


def test_every_registered_oracle_is_documented():
    documented = {_vuln_class(cells[1]) for cells in _oracle_proven_rows()}
    undocumented = sorted(set(ORACLES) - documented)
    assert not undocumented, (
        "these oracles are registered but COVERAGE.md never lists them as oracle-proven: "
        + ", ".join(undocumented)
    )


def test_docs_quote_the_class_count_the_registry_holds():
    count = len(ORACLES)
    for path in (README, POSITIONING):
        text = path.read_text(encoding="utf-8")
        assert f"{count} oracle-validated runtime classes" in text, (
            f"{path.name} does not quote the {count} classes registered in "
            "rampart/validation/registry.py; docs quote docs/COVERAGE.md's number"
        )


def _section_rows(heading: str) -> list[list[str]]:
    """The table rows under one `### ` heading in COVERAGE.md, split into cells."""
    text = COVERAGE.read_text(encoding="utf-8")
    assert heading in text, f"COVERAGE.md has no '{heading}' section"
    section = text.split(heading, 1)[1].split("\n### ", 1)[0]
    rows = []
    for line in section.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 3 or cells[0] == "Class" or set(cells[0]) <= {"-"}:
            continue
        rows.append(cells)
    return rows


def test_out_of_band_rows_sit_in_the_oracle_proven_tier():
    # Blind SSRF and blind XXE need a second, independently injected callback that must also fire,
    # which is the oracle-proven bar. Filing them lower would claim less proof than the oracle gives.
    names = [cells[0] for cells in _oracle_proven_rows()]
    for expected in ("Blind SSRF", "Blind XXE"):
        assert any(expected in name for name in names), (
            f"{expected} belongs in the oracle-proven tier: its oracle requires two independent callbacks"
        )


def test_the_single_observation_tier_holds_only_the_grpc_row():
    rows = _section_rows("### single-observation")
    assert rows, "the single-observation tier must still list gRPC server reflection"
    for cells in rows:
        assert "grpc" in cells[2].lower(), (
            f"{cells[0]} sits in the single-observation tier but is not a gRPC observation; "
            "a runtime class with a reproduction count belongs in oracle-proven"
        )
