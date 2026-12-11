"""The run panel's counters must agree with the stage details they sit beside.

A reader (correctly) read "endpoints_tested 0" off a panel whose data said 17, because the two-column
counter grid put the left column's value next to the right column's label. Two things keep that from
happening again: the counters render one per row, and a real run's numbers are checked against each
other - the dast stage detail, the counter and the report metric all come from one run.
"""

import re

from conftest import make_engagement

from rampart.reporting import ReportBuilder


def _run(tmp_path, vuln_server):
    eng = make_engagement(tmp_path, vuln_server.port)
    eng.run_scan()
    return eng, ReportBuilder(
        eng.store.load_findings(),
        eng.scope,
        eng.store.load_appmodel(),
        eng.store.load_scan(),
        {},
    )


def test_a_run_that_tests_endpoints_says_so_in_the_detail_and_the_counter(tmp_path, vuln_server):
    eng, rb = _run(tmp_path, vuln_server)
    run = rb.run_summary()
    dast = [s for s in run["stages"] if s["name"] == "dast"][0]
    detail_count = int(re.search(r"(\d+) endpoint\(s\) tested", dast["detail"]).group(1))
    assert detail_count > 0, "the demo target has endpoints; the dast stage must test some"
    assert run["counters"]["endpoints_tested"] == detail_count, (
        f"stage detail says {detail_count}, counter says {run['counters']['endpoints_tested']}"
    )
    assert rb.metrics()["endpoints_tested"] == detail_count, "the report metric must agree too"


def test_browser_discovery_is_counted_as_endpoints_not_pages(tmp_path, vuln_server):
    # The counter used to be called browser_pages while holding a count of endpoints: a mislabel
    # reads as a measurement of something else.
    eng, rb = _run(tmp_path, vuln_server)
    counters = rb.run_summary()["counters"]
    assert "browser_endpoints" in counters
    assert "browser_pages" not in counters


def test_counters_are_not_laid_out_two_up(tmp_path, vuln_server):
    # Two-up counters put the left value beside the right label, which is how "endpoints_tested 0"
    # got read off a panel whose data said 17. The counters must not be in the two-column grid.
    eng, rb = _run(tmp_path, vuln_server)
    html = rb.to_html()
    first = sorted(rb.run_summary()["counters"].items())[0]
    two_up = f'<div class="grid2"><div class="row"><span>{first[0]}</span><b>{first[1]}</b>'
    assert two_up not in html, "counters must render one per row, not side by side"
    assert f"<span>{first[0]}</span><b>{first[1]}</b>" in html, "each counter keeps label and value together"
