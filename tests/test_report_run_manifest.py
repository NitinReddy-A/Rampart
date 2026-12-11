"""The run manifest belongs in the report, not only in a file beside it.

A findings list cannot tell a clean target from a scan that skipped a stage, hit a denied budget or
crashed halfway. These tests pin that the report itself carries the run: per stage a status, a
duration and a detail line, plus the counters that show the scan looked at something - in JSON,
Markdown and HTML - and that a scan recorded before the manifest existed still renders unchanged.
"""

import json
import re

from conftest import write_engagement

from rampart.observability import RunManifest
from rampart.reporting import ReportBuilder
from rampart.schemas.scope import EngagementScope


def _scope(tmp_path):
    return EngagementScope.from_file(write_engagement(tmp_path, 18602))


def _manifest():
    """A real manifest, built by its own producer, so the report reads the shape it actually gets."""
    man = RunManifest(engagement_id="e", target="http://127.0.0.1:18602", version="1.2.0")
    man.mark("recon")
    man.done("recon", "12 page(s), 3 tech")
    man.mark("dast")
    man.done("dast", "12 endpoint(s) tested")
    man.skip("sast", "stage disabled")
    man.mark("agents")
    man.fail("agents", "provider unreachable: connection refused")
    man.counters.update(
        {
            "endpoints_tested": 12,
            "hypotheses": 84,
            "findings": 0,
            "requests_denied": 2,
            "scan_complete": False,
        }
    )
    man.warn("run incomplete: agents stage failed")
    return man.as_dict()


def _builder(tmp_path, scan):
    return ReportBuilder([], _scope(tmp_path), None, scan, {})


# ------------------------------------------------------------------------------- JSON
def test_json_report_carries_the_run(tmp_path):
    doc = json.loads(_builder(tmp_path, {"manifest": _manifest()}).to_json())
    run = doc["run"]
    assert [s["name"] for s in run["stages"]] == ["recon", "dast", "sast", "agents"]
    assert run["stages_ok"] == 2 and run["stages_skipped"] == 1 and run["stages_errored"] == 1
    assert run["counters"]["endpoints_tested"] == 12
    assert run["counters"]["scan_complete"] is False
    assert run["warnings"] == ["run incomplete: agents stage failed"]
    errored = [s for s in run["stages"] if s["status"] == "error"][0]
    assert "connection refused" in errored["error"]


def test_json_report_omits_run_when_the_scan_has_no_manifest(tmp_path):
    # A scan recorded before the manifest existed must not grow an empty or invented run section.
    doc = json.loads(_builder(tmp_path, {"hypotheses": []}).to_json())
    assert "run" not in doc


# --------------------------------------------------------------------------- Markdown
def test_markdown_report_shows_stages_and_counters(tmp_path):
    out = _builder(tmp_path, {"manifest": _manifest()}).to_markdown()
    assert "## Run" in out
    assert "2 stage(s) ok, 1 skipped, 1 errored" in out
    for stage in ("recon", "dast", "sast", "agents"):
        assert f"| {stage} |" in out
    assert "stage disabled" in out, "a skipped stage must say why it was skipped"
    assert "connection refused" in out, "a failed stage must show its error, not just 'error'"
    assert "endpoints_tested 12" in out
    assert "scan_complete False" in out
    assert "Warning:** run incomplete: agents stage failed" in out


def test_markdown_report_has_no_run_section_without_a_manifest(tmp_path):
    out = _builder(tmp_path, {"hypotheses": []}).to_markdown()
    assert "## Run" not in out


def test_run_section_escapes_target_controlled_detail(tmp_path):
    # Stage details carry target text (a page count, a tech name, an exception message). A pipe or a
    # newline in one must not break the table, and markup must not pass through unescaped.
    man = _manifest()
    man["stages"][0]["detail"] = "12 pages <script>alert('x')</script> | extra"
    md_out = _builder(tmp_path, {"manifest": man}).to_markdown()
    row = [line for line in md_out.splitlines() if line.startswith("| recon |")][0]
    assert "<script>" not in row
    cells = re.split(r"(?<!\\)\|", row)  # only an UNescaped pipe splits a GFM cell
    assert len(cells) == 6, f"an unescaped pipe would split the table row: {row}"
    assert "\\|" in row, "the pipe inside the detail must be escaped, not dropped"


# ------------------------------------------------------------------------------- HTML
def test_html_report_shows_the_run_panel(tmp_path):
    out = _builder(tmp_path, {"manifest": _manifest()}).to_html()
    assert "<h2>Run</h2>" in out
    assert "1 skipped" in out and "1 errored" in out
    assert "endpoints_tested" in out
    assert "run incomplete: agents stage failed" in out


def test_html_report_escapes_stage_detail(tmp_path):
    man = _manifest()
    man["stages"][0]["detail"] = "<script>alert('srv')</script>"
    out = _builder(tmp_path, {"manifest": man}).to_html()
    assert "<script>alert('srv')</script>" not in out
    assert "&lt;script&gt;" in out


def test_html_report_has_no_run_panel_without_a_manifest(tmp_path):
    out = _builder(tmp_path, {"hypotheses": []}).to_html()
    assert "<h2>Run</h2>" not in out


# ---------------------------------------------------------------------------- durations
def test_durations_are_human_readable():
    from rampart.reporting.report import fmt_duration  # imported here so the rest fail as assertions

    assert fmt_duration(0) == "0 ms"
    assert fmt_duration(340) == "340 ms"
    assert fmt_duration(1234) == "1.2 s"
    assert fmt_duration(125_000) == "2 m 05 s"
    assert fmt_duration(None) == "—"


def test_stage_durations_are_measured_not_placeholder():
    # A table that always reads zero would be worse than no table: pin that the numbers come from
    # the stage clock. (The report renders what the manifest measured; this proves it measures.)
    import time

    man = RunManifest()
    man.mark("dast")
    time.sleep(0.02)
    man.done("dast")
    assert man.stages[0].duration_ms >= 15, man.stages[0].duration_ms
    assert man.as_dict()["stages"][0]["duration_ms"] >= 15
    # ... and a stage that never finished has no invented duration.
    man.mark("agents")
    assert man.as_dict()["stages"][1]["duration_ms"] is None
