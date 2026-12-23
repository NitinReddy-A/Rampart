"""A body probe carries the endpoint's other fields.

An endpoint that validates its whole body rejects a request carrying one field, so the value under
test never reaches a sink and a vulnerable endpoint is reported clean. The probe now sends the
other body fields the crawl saw, filled with a benign value.
"""

from __future__ import annotations

from rampart.intelligence.deterministic import DeterministicProvider
from rampart.validation.inject import LocatedRunner


class _Outcome:
    executed = True
    body = ""


class _RecordingRunner:
    def __init__(self):
        self.posts = []
        self.engagement_id = "eng-siblings"

    def get(self, path, session=None, query=None, **kw):
        return _Outcome()

    def post(self, path, body, session=None, **kw):
        self.posts.append({"path": path, "body": body, "kw": kw})
        return _Outcome()


def _hyp(**kw):
    base = {"param_in": "body", "selector_param": "comment", "param_encoding": "form"}
    base.update(kw)
    return base


def test_a_form_probe_carries_the_other_fields():
    inner = _RecordingRunner()
    LocatedRunner(inner, _hyp(param_siblings=["author", "email"])).get(
        "/post", query={"comment": "x"}, session=None
    )
    body = inner.posts[0]["body"]
    assert body == "author=1&email=1&comment=x"
    assert inner.posts[0]["kw"]["content_type"] == "application/x-www-form-urlencoded"


def test_a_json_probe_carries_the_other_fields():
    inner = _RecordingRunner()
    LocatedRunner(inner, _hyp(param_encoding="", param_siblings=["author"])).get(
        "/api/comment", query={"comment": "x"}, session=None
    )
    assert inner.posts[0]["body"] == {"author": "1", "comment": "x"}


def test_a_probe_with_no_siblings_is_unchanged():
    inner = _RecordingRunner()
    LocatedRunner(inner, _hyp()).get("/post", query={"comment": "x"}, session=None)
    assert inner.posts[0]["body"] == "comment=x"


def test_the_hypothesis_carries_the_endpoint_body_fields():
    appmodel = {
        "principals": [{"id": "p1", "role": "user"}],
        "endpoints": [
            {
                "id": "ep_comment",
                "method": "POST",
                "path": "/post",
                "parameters": [
                    {"name": "author", "in": "body", "encoding": "form"},
                    {"name": "comment", "in": "body", "encoding": "form"},
                    {"name": "page", "in": "query"},
                ],
            }
        ],
    }
    hyps = DeterministicProvider().propose_web_hypotheses(appmodel)
    for h in hyps:
        if h.get("selector_param") == "comment":
            assert h["param_siblings"] == ["author"]
        if h.get("selector_param") == "author":
            assert h["param_siblings"] == ["comment"]


def test_a_query_parameter_hypothesis_has_no_siblings():
    appmodel = {
        "principals": [{"id": "p1", "role": "user"}],
        "endpoints": [
            {
                "id": "ep_search",
                "method": "GET",
                "path": "/search",
                "parameters": [{"name": "q", "in": "query"}],
            }
        ],
    }
    hyps = DeterministicProvider().propose_web_hypotheses(appmodel)
    assert hyps
    assert all(h["param_siblings"] == [] for h in hyps)
