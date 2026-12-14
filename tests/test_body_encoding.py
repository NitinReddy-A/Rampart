"""A body probe is sent in the encoding the endpoint actually reads.

A form with no ``enctype`` submits ``application/x-www-form-urlencoded``, but the crawl recorded
only the field names and the validator sent a JSON body. A server that reads form fields ignores
that body, the probe never reaches the sink, and a vulnerable endpoint is reported clean. These
tests pin the encoding to the form and the probe to the encoding.
"""

from __future__ import annotations

from rampart.intelligence.deterministic import DeterministicProvider
from rampart.recon import Crawler
from rampart.validation.inject import LocatedRunner

_PAGE = """
<html><body>
<form action="/login" method="post">
  <input name="username"><input name="password">
</form>
<form action="/api/search" method="post" enctype="application/json">
  <input name="q">
</form>
</body></html>
"""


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
    def __init__(self, body):
        self.executed = True
        self.body = body
        self.response = _Resp(body, {"content-type": "text/html"})


class _PageRunner:
    def __init__(self, pages):
        self.pages = pages

    def get(self, path, session=None, **kw):
        return _Outcome(self.pages.get(path, ""))


class _RecordingRunner:
    """Records how a probe was sent."""

    def __init__(self):
        self.posts = []
        self.engagement_id = "eng-encoding"

    def get(self, path, session=None, query=None, **kw):
        return _Outcome("")

    def post(self, path, body, session=None, **kw):
        self.posts.append({"path": path, "body": body, "kw": kw})
        return _Outcome("")


def _crawled_parameters():
    runner = _PageRunner({"/": _PAGE})
    res = Crawler(runner, _Scope(), "127.0.0.1", 8080, "http").crawl(["/"])
    by_path = {ep.path: ep for ep in res.endpoints}
    return by_path


def test_a_form_without_enctype_is_recorded_as_form_encoded():
    ep = _crawled_parameters()["/login"]
    encodings = {p["name"]: p.get("encoding") for p in ep.parameters if p.get("in") == "body"}
    assert encodings == {"username": "form", "password": "form"}


def test_a_json_enctype_form_is_recorded_as_json():
    ep = _crawled_parameters()["/api/search"]
    encodings = {p["name"]: p.get("encoding") for p in ep.parameters if p.get("in") == "body"}
    assert encodings == {"q": "json"}


def test_a_query_parameter_carries_no_encoding():
    runner = _PageRunner({"/": '<html><a href="/s?term=x">x</a></html>'})
    res = Crawler(runner, _Scope(), "127.0.0.1", 8080, "http").crawl(["/"])
    ep = next(e for e in res.endpoints if e.path == "/s")
    term = next(p for p in ep.parameters if p["name"] == "term")
    assert "encoding" not in term


def test_the_hypothesis_carries_the_body_encoding():
    appmodel = {
        "principals": [{"id": "p1", "role": "user"}],
        "endpoints": [
            {
                "id": "ep_login",
                "method": "POST",
                "path": "/login",
                "parameters": [{"name": "username", "in": "body", "encoding": "form"}],
            }
        ],
    }
    hyps = DeterministicProvider().propose_web_hypotheses(appmodel)
    body_hyps = [h for h in hyps if h.get("selector_param") == "username"]
    assert body_hyps, "a body parameter must produce hypotheses"
    assert all(h["param_in"] == "body" for h in body_hyps)
    assert all(h["param_encoding"] == "form" for h in body_hyps)


def test_a_form_encoded_body_probe_is_urlencoded_not_json():
    inner = _RecordingRunner()
    runner = LocatedRunner(
        inner, {"param_in": "body", "param_encoding": "form", "selector_param": "username"}
    )
    runner.get("/login", query={"username": "a b'c"}, session=None)
    assert inner.posts, "the probe must be sent as a POST"
    sent = inner.posts[0]
    assert sent["body"] == "username=a+b%27c"
    assert sent["kw"]["content_type"] == "application/x-www-form-urlencoded"


def test_a_body_probe_without_a_recorded_encoding_stays_json():
    inner = _RecordingRunner()
    runner = LocatedRunner(inner, {"param_in": "body", "selector_param": "q"})
    runner.get("/api/search", query={"q": "1"}, session=None)
    sent = inner.posts[0]
    assert sent["body"] == {"q": "1"}
    assert "content_type" not in sent["kw"]
