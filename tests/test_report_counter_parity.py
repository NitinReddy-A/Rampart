"""Every counter has to reach every report format, with the same value.

The run panel exists so a reader can tell a clean target from a scan that skipped a stage. That only
works if the JSON, the Markdown and the HTML say the same thing: a counter added to one format and
forgotten in another is a report that quietly disagrees with itself.
"""

from __future__ import annotations

import json
import re

from conftest import make_engagement

from rampart.reporting import ReportBuilder


def _report(tmp_path, vuln_server):
    eng = make_engagement(tmp_path, vuln_server.port)
    eng.run_scan()
    return ReportBuilder(
        eng.store.load_findings(),
        eng.scope,
        eng.store.load_appmodel(),
        eng.store.load_scan(),
        {},
    )


def _counters_in_html(html: str) -> dict[str, str]:
    marker = "Counters — did this run look at anything?"
    assert marker in html, "the HTML report must keep its counters block"
    block = html.split(marker, 1)[1]
    end = block.find('<div class="panel"')
    if end != -1:
        block = block[:end]
    return dict(re.findall(r'<div class="row"><span>([^<]+)</span><b>([^<]+)</b></div>', block))


def _counters_in_markdown(md: str) -> dict[str, str]:
    match = re.search(r"^- \*\*Counters:\*\* (.+)$", md, re.MULTILINE)
    assert match, "the Markdown report must keep its Counters line"
    pairs = {}
    for item in match.group(1).split(", "):
        key, _, value = item.rpartition(" ")
        pairs[key.replace("\\", "")] = value.replace("\\", "")
    return pairs


def test_the_demo_run_records_counters(tmp_path, vuln_server):
    rb = _report(tmp_path, vuln_server)
    counters = rb.run_summary()["counters"]
    assert counters, "a real run must record counters"
    assert counters["endpoints_tested"] > 0, "the demo target has endpoints to test"


def test_json_markdown_and_html_carry_the_same_counters(tmp_path, vuln_server):
    rb = _report(tmp_path, vuln_server)
    expected = rb.run_summary()["counters"]

    js = json.loads(rb.to_json())
    assert js["run"]["counters"] == expected, "the JSON report must carry the run's counters unchanged"

    html = _counters_in_html(rb.to_html())
    md = _counters_in_markdown(rb.to_markdown())

    expected_str = {str(k): str(v) for k, v in expected.items()}
    assert html == expected_str, f"HTML counters differ: {html} != {expected_str}"
    assert md == expected_str, f"Markdown counters differ: {md} != {expected_str}"
