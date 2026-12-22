"""Baseline / diff mode: a CI gate that fires on NEW findings, not on inherited debt."""

from __future__ import annotations

import json
import os

import pytest
from conftest import write_engagement

from rampart import cli
from rampart.reporting.baseline import Baseline, diff, fingerprint


def _finding(vuln_class="sqli", path="/search", param="q", title="SQL injection", dedupe_key=""):
    # A finding a run actually produces is validated and open. The status is spelled out here
    # because a baseline counts only confirmed findings as known, and remembers a dropped
    # candidate only so that a later confirmation reads as a promotion rather than as new.
    return {
        "vuln_class": vuln_class,
        "title": title,
        "severity": "high",
        "dedupe_key": dedupe_key,
        "endpoint": {"path": path, "parameter": param},
        "verification": {"validated": True},
        "state": "Validated",
    }


def test_fingerprint_is_stable_and_discriminating():
    a = _finding()
    assert fingerprint(a) == fingerprint(dict(a))  # no ids, timestamps or evidence in the basis
    assert fingerprint(a) != fingerprint(_finding(param="id"))
    assert fingerprint(a) != fingerprint(_finding(path="/users"))
    assert fingerprint(a) != fingerprint(_finding(vuln_class="ssrf"))


def test_fingerprint_prefers_the_engine_dedupe_key():
    # Two SQLi on different parameters share a dedupe key when the engine decided they are one bug.
    one = _finding(param="q", dedupe_key="sqli:/search")
    two = _finding(param="sort", dedupe_key="sqli:/search")
    assert fingerprint(one) == fingerprint(two)
    # Different dedupe key, same class: distinct.
    assert fingerprint(one) != fingerprint(_finding(param="q", dedupe_key="sqli:/other"))


def test_baseline_round_trip(tmp_path):
    path = str(tmp_path / "baseline.json")
    Baseline.from_findings([_finding()]).save(path)
    loaded = Baseline.load(path)
    assert loaded.fingerprints() == {fingerprint(_finding())}
    assert loaded.entries[0]["vuln_class"] == "sqli"
    assert loaded.entries[0]["endpoint"] == "/search"


def test_baseline_rejects_foreign_files(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"findings": []}))
    with pytest.raises(ValueError):
        Baseline.load(str(bad))
    bad.write_text(json.dumps({"version": 99, "entries": []}))
    with pytest.raises(ValueError):
        Baseline.load(str(bad))


def test_diff_splits_new_known_and_fixed():
    base = Baseline.from_findings([_finding(), _finding(vuln_class="ssrf", path="/fetch")])
    current = [_finding(), _finding(vuln_class="xss", path="/comment", title="XSS")]
    d = diff(current, base)
    assert d.summary() == {"new": 1, "known": 1, "promoted": 0, "fixed": 1}
    assert d.new[0]["vuln_class"] == "xss"
    assert d.fixed[0]["vuln_class"] == "ssrf"


def _run(argv, capsys):
    rc = cli.main(argv)
    out = capsys.readouterr()
    return rc, out.out + out.err


def _scan(tmp_path, vuln_server, capsys, *extra):
    scope_file = write_engagement(tmp_path, vuln_server.port)
    return _run(
        [
            "test",
            "--scope-file",
            scope_file,
            "--target",
            vuln_server.base_url,
            "--work-dir",
            str(tmp_path / "run"),
            "--openapi",
            str(tmp_path / "openapi.json"),
            "--appmodel-seed",
            str(tmp_path / "seed.json"),
            "--report",
            "json",
            *extra,
        ],
        capsys,
    )


def test_gate_blocks_without_a_baseline_and_passes_with_one(tmp_path, vuln_server, capsys):
    """The gap: a gate that blocks on the demo target's known bugs can never be turned on.
    With a baseline of those bugs, the same scan passes; a bug the baseline never saw fails."""
    baseline = str(tmp_path / "baseline.json")

    rc, out = _scan(tmp_path, vuln_server, capsys, "--ci", "--fail-on", "high")
    assert rc == 1, out
    assert "CI gate failed" in out

    rc, out = _scan(tmp_path, vuln_server, capsys, "--ci", "--fail-on", "high", "--baseline-out", baseline)
    assert rc == 1, out
    assert os.path.exists(baseline)
    assert "baseline written" in out

    rc, out = _scan(tmp_path, vuln_server, capsys, "--ci", "--fail-on", "high", "--baseline", baseline)
    assert rc == 0, out
    assert "0 new" in out
    assert "CI gate passed" in out

    # Drop the baseline's record of one high finding: it counts as new and the gate fires.
    payload = json.loads(open(baseline, encoding="utf-8").read())
    payload["entries"] = payload["entries"][1:]
    with open(baseline, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    rc, out = _scan(tmp_path, vuln_server, capsys, "--ci", "--fail-on", "high", "--baseline", baseline)
    assert rc == 1, out
    assert "new:" in out


def test_unreadable_baseline_is_a_refusal_not_a_pass(tmp_path, vuln_server, capsys):
    junk = tmp_path / "junk.json"
    junk.write_text("not json at all")
    rc, out = _scan(tmp_path, vuln_server, capsys, "--ci", "--baseline", str(junk))
    assert rc == 2, out
    assert "baseline not usable" in out
