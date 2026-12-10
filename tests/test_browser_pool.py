"""Browser pool: one Chromium launch serves many renders, each in a fresh context."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from rampart.browser.engine import PlaywrightDriver
from rampart.browser.pool import BrowserPool

pytestmark = pytest.mark.skipif(
    not PlaywrightDriver().is_available(), reason="playwright + chromium not installed"
)

_PAGE = b"""<html><body><div id=x></div>
<script>document.getElementById('x').innerHTML = '<img src=x onerror=alert(1)>';</script>
</body></html>"""


class _H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(_PAGE)))
        self.end_headers()
        self.wfile.write(_PAGE)

    def log_message(self, *a):
        pass


@pytest.fixture()
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


def test_pool_reuses_one_browser_and_still_detects_execution(server):
    with BrowserPool() as pool:
        first = pool.render(server)
        second = pool.render(server)
        assert pool.launches == 1
    assert first.error == "" and second.error == ""
    assert first.executed_markers and second.executed_markers
    assert first.blocked_requests == [] and second.blocked_requests == []


def test_render_outside_the_pool_context_is_refused():
    with pytest.raises(RuntimeError):
        BrowserPool().render("http://127.0.0.1:1/")


def test_stored_xss_reproduction_sweep_uses_one_pool(monkeypatch):
    """No Playwright needed: the pool is faked, and the oracle must render every reproduction
    through one pool instead of launching a browser per read."""
    import rampart.browser.pool as pool_mod
    from rampart.browser.engine import RenderResult, run_stored_xss_oracle

    class _FakePool:
        instances = 0
        renders = 0

        def __init__(self, driver=None):
            type(self).instances += 1
            self.driver = driver

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def render(self, url, **kwargs):
            type(self).renders += 1
            r = RenderResult(url=url)
            r.executed_markers = ["TOKEN-1"]
            return r

    class _Driver(PlaywrightDriver):
        def is_available(self):
            return True

    monkeypatch.setattr(pool_mod, "BrowserPool", _FakePool)
    verdict = run_stored_xss_oracle(
        _Driver(),
        read_url="http://127.0.0.1:1/x",
        token="TOKEN-1",
        write_outcome_bool=True,
        reproductions=3,
    )
    assert _FakePool.instances == 1
    assert _FakePool.renders == 3
    assert verdict.validated is True
