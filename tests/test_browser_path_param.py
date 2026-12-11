"""The browser pass tests path parameters, not just the query string.

Route-based DOM XSS lives in a path segment (a route rendered from ``location.pathname``), and the
browser oracle only ever built ``?param=payload`` URLs, so a path parameter was never rendered in a
browser at all — while the HTTP hypotheses already enumerate it.
"""

from __future__ import annotations

from rampart.browser.engine import DOMXSS_TOKEN, RenderResult, run_dom_xss_oracle

BASE = "http://127.0.0.1:8080"


class _RecordingDriver:
    """Executes the canary only when the payload is in the URL, and records every URL rendered."""

    install_hint = ""

    def is_available(self):
        return True

    def __init__(self):
        self.urls: list[str] = []

    def render(self, url, headers=None, allow=None, on_request=None):
        # headers is accepted because the oracles pass the scope account's auth header; this double
        # does not need it, but it must not be a reason for the suite to break once it is passed.
        self.urls.append(url)
        executed = "onerror" in url or "__rampart_xss" in url
        return RenderResult(url=url, executed_markers=[DOMXSS_TOKEN] if executed else [])


def test_path_parameter_payload_goes_in_the_path_segment():
    driver = _RecordingDriver()
    v = run_dom_xss_oracle(driver, BASE, "/orders/{id}", "id", param_in="path")
    assert v.validated is True
    # the malicious renders carry the payload in the path, never in a query string
    mal = [u for u in driver.urls if "onerror" in u]
    assert mal, driver.urls
    assert all("?" not in u for u in mal)
    assert all(u.startswith(f"{BASE}/orders/") for u in mal)


def test_path_payload_is_percent_encoded_like_a_real_client():
    driver = _RecordingDriver()
    run_dom_xss_oracle(driver, BASE, "/orders/{id}", "id", param_in="path")
    mal = [u for u in driver.urls if "onerror" in u][0]
    assert '"' not in mal  # a raw quote would make an invalid request line
    assert "%22" in mal


def test_query_parameter_still_uses_the_query_string():
    driver = _RecordingDriver()
    v = run_dom_xss_oracle(driver, BASE, "/search", "q")
    assert v.validated is True
    mal = [u for u in driver.urls if "onerror" in u]
    assert all("?q=" in u for u in mal)


def test_path_parameter_with_no_placeholder_replaces_the_last_segment():
    driver = _RecordingDriver()
    run_dom_xss_oracle(driver, BASE, "/orders/1043", "id", param_in="path")
    mal = [u for u in driver.urls if "onerror" in u][0]
    assert mal.startswith(f"{BASE}/orders/%22")
