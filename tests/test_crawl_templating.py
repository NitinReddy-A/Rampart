"""Crawl coverage: path templating (so IDOR has something to check) and the authenticated crawl."""

from __future__ import annotations

from rampart.recon import Crawler
from rampart.recon.templating import template_key, templatize


class _Scope:
    def host_scope(self, host):
        return type("HS", (), {"paths_include": ["/**"]})()

    def path_excluded(self, path):
        return False


class _Resp:
    def __init__(self, body, headers):
        self.body = body
        self.headers = headers


class _Outcome:
    def __init__(self, body="<html></html>", headers=None):
        self.executed = True
        self.body = body
        self.response = _Resp(body, headers or {"content-type": "text/html"})


class _Runner:
    """Records the session each request used and serves canned pages."""

    def __init__(self, pages):
        self.pages = pages
        self.sessions = []

    def get(self, path, session=None, **kw):
        self.sessions.append((path, session))
        return _Outcome(self.pages.get(path, "<html></html>"))


def test_numeric_and_uuid_segments_become_parameters():
    tmpl, params = templatize("/orders/1043/items/7")
    assert tmpl == "/orders/{id}/items/{id2}"
    assert [p["in"] for p in params] == ["path", "path"]
    assert params[0]["example"] == "1043"

    tmpl, params = templatize("/users/9f8b7c6d-1234-4321-8765-0a1b2c3d4e5f")
    assert tmpl == "/users/{id}"
    assert params[0]["type"] == "uuid"


def test_version_and_static_segments_are_left_alone():
    assert templatize("/v1/users")[0] == "/v1/users"
    assert templatize("/static/js/app.js")[0] == "/static/js/app.js"
    assert template_key("/a/1/")[0] == "/a/{id}"


def test_crawl_collapses_ids_into_one_endpoint_with_a_path_param():
    pages = {
        "/": '<a href="/orders/1043">a</a><a href="/orders/1044">b</a>',
        "/orders/1043": "<html>one</html>",
        "/orders/1044": "<html>two</html>",
    }
    res = Crawler(_Runner(pages), _Scope(), "127.0.0.1", 8080, "http").crawl(["/"])
    paths = {e.path for e in res.endpoints}
    assert "/orders/{id}" in paths
    ep = next(e for e in res.endpoints if e.path == "/orders/{id}")
    assert any(p["name"] == "id" and p["in"] == "path" for p in ep.parameters)


def test_crawl_uses_the_engagement_session_when_given_one():
    runner = _Runner({"/": '<a href="/admin/7">x</a>', "/admin/7": "<html>admin</html>"})
    Crawler(runner, _Scope(), "127.0.0.1", 8080, "http", session="sess-1").crawl(["/"])
    assert runner.sessions
    assert all(s == "sess-1" for _, s in runner.sessions)


def test_four_digit_years_are_not_treated_as_identifiers():
    assert templatize("/2024/report")[0] == "/2024/report"
    assert templatize("/archive/2024/12")[0] == "/archive/2024/{id}"
    assert templatize("/orders/7")[0] == "/orders/{id}"
