"""The run manifest: stage timings, statuses, counters and the file it writes."""

from __future__ import annotations

import json

from rampart.observability import RunManifest


def test_stage_timing_and_status():
    m = RunManifest("eng-1", "http://127.0.0.1:9", "1.2.3")
    m.mark("recon")
    m.done("recon", "12 pages")
    m.skip("sast", "no --repo")
    d = m.as_dict()
    stages = {s["name"]: s for s in d["stages"]}
    assert stages["recon"]["status"] == "ok"
    assert stages["recon"]["duration_ms"] >= 0
    assert stages["recon"]["detail"] == "12 pages"
    assert stages["sast"]["status"] == "skipped"
    assert d["total_stage_ms"] >= 0
    assert d["engagement_id"] == "eng-1"


def test_failure_is_recorded_not_swallowed():
    m = RunManifest()
    m.mark("dast")
    m.fail("dast", "target unreachable")
    stage = m.as_dict()["stages"][0]
    assert stage["status"] == "error"
    assert "unreachable" in stage["error"]


def test_counters_and_warnings_are_deduplicated():
    m = RunManifest()
    m.count("endpoints_tested", 7)
    m.warn("budget denied 3 request(s)")
    m.warn("budget denied 3 request(s)")
    d = m.as_dict()
    assert d["counters"]["endpoints_tested"] == 7
    assert len(d["warnings"]) == 1


def test_write_produces_parseable_json(tmp_path):
    m = RunManifest("eng-2", "http://t", "0.0.1")
    m.mark("recon")
    m.done("recon")
    path = m.write(str(tmp_path))
    assert path and path.endswith("manifest.json")
    data = json.loads(open(path, encoding="utf-8").read())
    assert data["stages"][0]["name"] == "recon"


def test_write_is_optional_and_never_raises():
    assert RunManifest().write(None) is None
