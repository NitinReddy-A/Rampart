"""The browser pass rendered anonymously, so every page behind the test account's login was
invisible to it even when the scope carried a test account (the HTTP runner and the crawl already
authenticated). These tests pin the fix: the sweep takes the account's auth header and threads it
into every render, and a failed login degrades to the old anonymous sweep with a phase note
instead of failing the pass.

The stub-driver tests run everywhere; the last one launches a real browser and is opt-in
(``RAMPART_BROWSER_TESTS=1``), proving the header actually reaches the page request.
"""

import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import make_engagement, write_engagement

import rampart.browser as browser_pkg
from rampart.browser import available, browser_discover
from rampart.browser.engine import RenderResult, StubDriver, run_dom_xss_oracle, run_stored_xss_oracle
from rampart.engagement import Engagement, EngagementConfig

BASE = "http://127.0.0.1:65500"  # arbitrary; StubDriver matches on URL substrings, not the host
AUTH = {"Authorization": "Bearer test-session-token"}


class RecordingDriver(StubDriver):
    """A StubDriver that remembers the headers every render was given."""

    def __init__(self, responses=None, default=None):
        super().__init__(responses, default)
        self.seen_headers: list = []

    def render(self, url, headers=None, timeout=10.0, allow=None, on_request=None):
        self.seen_headers.append(headers)
        return super().render(url, headers=headers, timeout=timeout, allow=allow, on_request=on_request)

    def discover(self, url, headers=None, timeout=10.0, allow=None, on_request=None):
        self.seen_headers.append(headers)
        return super().render(url, headers=headers, timeout=timeout, allow=allow, on_request=on_request)


# ------------------------------------------------------------------ oracles: headers threaded
def test_dom_xss_oracle_sends_headers_on_every_render():
    # Execution evidence is irrelevant here: the point is that the control render AND every
    # reproduction carry the account's credential, otherwise a DOM XSS behind the login is missed.
    driver = RecordingDriver({}, default=RenderResult())
    run_dom_xss_oracle(driver, BASE, "/page", "q", allow=None, headers=AUTH)
    assert len(driver.seen_headers) >= 3, "expected the control plus the reproduction renders"
    assert all(h == AUTH for h in driver.seen_headers), driver.seen_headers


def test_dom_xss_oracle_stays_anonymous_without_headers():
    # A black-box scope (no test account) must keep behaving exactly as before: no headers at all.
    driver = RecordingDriver({}, default=RenderResult())
    run_dom_xss_oracle(driver, BASE, "/page", "q", allow=None)
    assert driver.seen_headers
    assert all(h is None for h in driver.seen_headers), driver.seen_headers


def test_stored_xss_oracle_sends_headers_on_every_read():
    token = "RAMPART_DOMXSS_stored_auth"
    driver = RecordingDriver({"/read": RenderResult(executed_markers=[token])})
    v = run_stored_xss_oracle(driver, True, f"{BASE}/read", token, headers=AUTH)
    assert v.validated is True
    assert len(driver.seen_headers) >= 2
    assert all(h == AUTH for h in driver.seen_headers), driver.seen_headers


def test_browser_discover_sends_headers_to_every_render():
    # Discovery has the same blind spot: rendered anonymously it never sees a route that only
    # appears for a signed-in user, so those endpoints are never added to the model at all.
    driver = RecordingDriver({}, default=RenderResult())
    browser_discover(driver, BASE, headers=AUTH)
    assert driver.seen_headers
    assert all(h == AUTH for h in driver.seen_headers), driver.seen_headers


# ------------------------------------------------------- engagement sweep: wired to the account
def _stub_browser(monkeypatch, driver):
    """Point run_browser at a scripted driver instead of a real Chromium."""
    monkeypatch.setattr(browser_pkg, "PlaywrightDriver", lambda: driver)
    monkeypatch.setattr(browser_pkg, "browser_skip_reason", lambda: "")


def test_run_browser_authenticates_as_the_scope_account(tmp_path, monkeypatch):
    eng = make_engagement(tmp_path, 65500)
    driver = RecordingDriver({}, default=RenderResult())
    _stub_browser(monkeypatch, driver)
    monkeypatch.setattr(eng.sessions, "auth_headers", lambda aid: {"Authorization": f"Bearer {aid}-tok"})

    eng.run_browser()

    assert driver.seen_headers, "the sweep should render at least one in-scope endpoint"
    assert all(h == {"Authorization": "Bearer user_a-tok"} for h in driver.seen_headers), driver.seen_headers
    notes = [n["msg"] for n in eng._stage_log if n["phase"] == "browser"]
    assert any("authenticated as user_a" in m for m in notes), notes


def test_run_browser_discovery_authenticates_as_the_scope_account(tmp_path, monkeypatch):
    scope = write_engagement(tmp_path, 65500)
    eng = Engagement(
        EngagementConfig(
            scope_file=scope,
            target="http://127.0.0.1:65500",
            work_dir=str(tmp_path / ".rampart"),
            openapi=str(tmp_path / "openapi.json"),
            appmodel_seed=str(tmp_path / "seed.json"),
            application="demo-shop-api",
            browser=True,
        )
    )
    driver = RecordingDriver({}, default=RenderResult())
    _stub_browser(monkeypatch, driver)
    monkeypatch.setattr(eng.sessions, "auth_headers", lambda aid: {"Authorization": f"Bearer {aid}-tok"})

    eng.browser_discovery()

    assert driver.seen_headers, "discovery should render the seed URL"
    assert all(h == {"Authorization": "Bearer user_a-tok"} for h in driver.seen_headers), driver.seen_headers


def test_run_browser_falls_back_to_anonymous_when_login_fails(tmp_path, monkeypatch):
    # A broken login must not cost the pass: the sweep still runs, unauthenticated, and says so.
    eng = make_engagement(tmp_path, 65500)
    driver = RecordingDriver({}, default=RenderResult())
    _stub_browser(monkeypatch, driver)

    def boom(account_id):
        raise RuntimeError("login rejected: bad credentials")

    monkeypatch.setattr(eng.sessions, "auth_headers", boom)

    eng.run_browser()

    assert driver.seen_headers, "the anonymous sweep must still run"
    assert all(not h for h in driver.seen_headers), driver.seen_headers
    notes = [n["msg"] for n in eng._stage_log if n["phase"] == "browser"]
    assert any("fell back to anonymous" in m and "bad credentials" in m for m in notes), notes


def test_black_box_scope_renders_anonymous_with_no_note(tmp_path, monkeypatch):
    # No test account in the scope: nothing to authenticate with, and no note claiming otherwise.
    eng = make_engagement(tmp_path, 65500)
    eng.scope.test_accounts = []
    driver = RecordingDriver({}, default=RenderResult())
    _stub_browser(monkeypatch, driver)

    eng.run_browser()

    assert driver.seen_headers
    assert all(not h for h in driver.seen_headers), driver.seen_headers
    notes = [n["msg"] for n in eng._stage_log if n["phase"] == "browser"]
    assert not any("authenticated" in m or "fell back" in m for m in notes), notes


# ------------------------------------------------------- real browser: the header really goes out
class _AuthGatedHandler(BaseHTTPRequestHandler):
    """Serves a canary that executes only for an authenticated request.

    The page cannot read the request header itself, so the server decides what HTML to send: the
    executing script exists only in the authenticated variant. If the credential never reaches the
    request, no marker is recorded - which is exactly the blind spot this PR closes.
    """

    def do_GET(self):  # noqa: N802 - http.server API
        authenticated = self.headers.get("Authorization") == AUTH["Authorization"]
        script = '<script>window.__rampart_xss && window.__rampart_xss("AUTH_PAGE_TOKEN")</script>'
        body = f"<html><body>{script if authenticated else 'anonymous'}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence the test run
        pass


@pytest.fixture
def auth_gated_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _AuthGatedHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.mark.skipif(
    not (available() and os.environ.get("RAMPART_BROWSER_TESTS")),
    reason="set RAMPART_BROWSER_TESTS=1 with Playwright+Chromium installed to run browser integration",
)
def test_playwright_render_sends_auth_headers(auth_gated_server):
    from rampart.browser import PlaywrightDriver

    driver = PlaywrightDriver()
    authed = driver.render(auth_gated_server + "/page", headers=AUTH)
    assert "AUTH_PAGE_TOKEN" in (authed.executed_markers or []), authed.error
    anon = driver.render(auth_gated_server + "/page")
    assert "AUTH_PAGE_TOKEN" not in (anon.executed_markers or []), "no headers -> the page stays anonymous"
