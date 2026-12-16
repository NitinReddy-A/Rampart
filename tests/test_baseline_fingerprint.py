"""A baseline fingerprint identifies an endpoint, not the URL a scan happened to use.

Findings record their endpoint as a full URL. If the fingerprint hashes that URL, the same target
on another port, or over https instead of http, turns every finding "new" and a CI gate fails on
every run. Only the path identifies the endpoint.
"""

from __future__ import annotations

import json

import pytest

from rampart.reporting.baseline import BASELINE_VERSION, Baseline, fingerprint


def _finding(url=None, path=None, vuln_class="MISCONFIG", title="Missing header"):
    ep = {}
    if url is not None:
        ep["url"] = url
    if path is not None:
        ep["path"] = path
    return {"vuln_class": vuln_class, "title": title, "endpoint": ep}


def test_the_same_endpoint_on_another_port_is_the_same_fingerprint():
    one = _finding(url="http://127.0.0.1:8080/api/x")
    two = _finding(url="http://127.0.0.1:49213/api/x")
    assert fingerprint(one) == fingerprint(two)


def test_http_and_https_are_the_same_endpoint():
    assert fingerprint(_finding(url="http://shop.example/api/x")) == fingerprint(
        _finding(url="https://shop.example/api/x")
    )


def test_a_recorded_path_and_a_full_url_agree():
    assert fingerprint(_finding(path="/api/x")) == fingerprint(_finding(url="http://127.0.0.1:8080/api/x"))


def test_different_paths_stay_different():
    assert fingerprint(_finding(url="http://h:1/api/x")) != fingerprint(_finding(url="http://h:1/api/y"))


def test_a_dedupe_key_still_wins_over_the_endpoint():
    a = {
        "vuln_class": "XSS",
        "title": "t",
        "dedupe_key": "app:XSS:/api/s",
        "endpoint": {"url": "http://h:1/api/s"},
    }
    b = {
        "vuln_class": "XSS",
        "title": "t",
        "dedupe_key": "app:XSS:/api/s",
        "endpoint": {"url": "http://h:9/api/s"},
    }
    assert fingerprint(a) == fingerprint(b)


def test_a_version_1_baseline_is_refused_with_a_clear_message(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"version": 1, "entries": []}), encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        Baseline.load(str(path))
    assert "version" in str(exc.value)


def test_a_current_baseline_round_trips(tmp_path):
    path = tmp_path / "baseline.json"
    saved = Baseline.from_findings([_finding(url="http://h:1/api/x")])
    saved.save(str(path))
    assert Baseline.load(str(path)).fingerprints() == saved.fingerprints()
    assert BASELINE_VERSION == 3


def test_a_bare_path_and_a_full_url_agree_even_with_a_query_string():
    # The endpoint is the path. A recorded bare path carrying a query and the same endpoint as a
    # full URL have to land on one fingerprint, or the fix only covers half the recordings.
    assert fingerprint(_finding(path="/api/x?term=1")) == fingerprint(
        _finding(url="http://127.0.0.1:8080/api/x?term=1")
    )


def test_the_query_string_does_not_change_the_fingerprint():
    # Deliberate: fingerprints ignore query parameters, so two findings that differ only there
    # collapse to one. That was already true of full-URL findings before this change.
    one = _finding(url="http://h:1/api/x?term=1")
    two = _finding(url="http://h:1/api/x?term=2")
    assert fingerprint(one) == fingerprint(two)
