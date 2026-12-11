"""Body-borne XSS proven by execution in a browser.

The HTTP oracle looks for unescaped markup in the served HTML; a body value that lands in a JS
string or an attribute executes without that regex ever firing. These tests pin the oracle's shape
with a scripted driver, and one opt-in test proves the real Playwright path against a local echo
fixture (RAMPART_BROWSER_TESTS=1).
"""

from __future__ import annotations

import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote

import pytest

from rampart.browser import available
from rampart.browser.engine import DOMXSS_TOKEN, RenderResult, run_body_xss_oracle

BASE = "http://127.0.0.1:8080"


class _FormDriver:
    """Executes the canary when the submitted value carries it, and records each submission."""

    install_hint = ""

    def __init__(self, executes=True):
        self.executes = executes
        self.forms: list[dict] = []

    def is_available(self):
        return True

    def render(self, url, allow=None, on_request=None, form=None):
        self.forms.append(dict(form or {}))
        value = str((form or {}).get("value", ""))
        hit = self.executes and "onerror" in value
        return RenderResult(url=url, executed_markers=[DOMXSS_TOKEN] if hit else [])


def test_body_xss_confirms_when_the_submitted_payload_executes():
    d = _FormDriver()
    v = run_body_xss_oracle(d, BASE, "/comment", "text")
    assert v.validated is True
    assert v.reproductions >= 2
    assert v.controls["control_executed"] is False
    assert v.controls["form"] == {"action": "/comment", "method": "POST", "field": "text"}
    # the control render plus 2+ reproductions, all as real form submissions
    assert len(d.forms) >= 3
    assert all(f["field"] == "text" and f["action"] == "/comment" for f in d.forms)


def test_body_xss_not_confirmed_when_nothing_executes():
    v = run_body_xss_oracle(_FormDriver(executes=False), BASE, "/comment", "text")
    assert v.validated is False
    assert v.reproductions == 0


def test_body_xss_not_confirmed_when_the_control_also_executes():
    class _Noisy(_FormDriver):
        def render(self, url, allow=None, on_request=None, form=None):
            self.forms.append(dict(form or {}))
            return RenderResult(url=url, executed_markers=[DOMXSS_TOKEN])

    v = run_body_xss_oracle(_Noisy(), BASE, "/comment", "text")
    assert v.controls["control_executed"] is True
    assert v.validated is False


def test_body_xss_records_reflection_without_suppressing_the_finding():
    # A body value in a JS context IS present in the response body, so reflection must not veto it.
    class _Reflecting(_FormDriver):
        def render(self, url, allow=None, on_request=None, form=None):
            self.forms.append(dict(form or {}))
            value = str((form or {}).get("value", ""))
            hit = "onerror" in value
            return RenderResult(
                url=url,
                executed_markers=[DOMXSS_TOKEN] if hit else [],
                response_body=f"<script>var v = '{value}';</script>",
            )

    v = run_body_xss_oracle(_Reflecting(), BASE, "/comment", "text")
    assert v.validated is True
    assert v.controls["server_reflected"] is True


def test_body_xss_degrades_without_a_browser_engine():
    class _NoEngine:
        install_hint = "pip install playwright"

        def is_available(self):
            return False

    v = run_body_xss_oracle(_NoEngine(), BASE, "/comment", "text")
    assert v.validated is False
    assert v.controls["engine_available"] is False


# --------------------------------------------------------------- real browser (opt-in)
class _EchoForm(BaseHTTPRequestHandler):
    """GET / serves a form; POST /comment echoes the field into a JS string, unescaped."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, body: str):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        self._send('<html><body><form method="post" action="/comment"></form></body></html>')

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        value = (parse_qs(raw).get("text") or [""])[0]
        # The sink the HTTP oracle cannot see: the server URL-encodes the value into a JS string
        # and the page decodes + writes it, so the raw markup never appears in the HTML source but
        # the browser executes it.
        self._send(
            "<html><body><script>document.write(decodeURIComponent("
            f'"{quote(value, safe="")}"));</script></body></html>'
        )


@pytest.mark.skipif(
    not (available() and os.environ.get("RAMPART_BROWSER_TESTS")),
    reason="set RAMPART_BROWSER_TESTS=1 with Playwright+Chromium installed",
)
def test_body_xss_end_to_end_in_a_real_browser():
    from rampart.browser import PlaywrightDriver

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _EchoForm)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        v = run_body_xss_oracle(PlaywrightDriver(), base, "/comment", "text")
        assert v.validated is True, v.reasons
        # the raw payload is never in the served HTML: this is the case the HTTP oracle misses
        assert v.controls["server_reflected"] is False
    finally:
        srv.shutdown()
