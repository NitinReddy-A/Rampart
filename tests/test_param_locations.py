"""Probes reach a parameter wherever it lives: query, request body, or path segment.

Regression: hypotheses were only ever generated for `in: query` parameters on GET
endpoints, so a JSON body field on a POST and a path identifier were never tested.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from rampart.intelligence.deterministic import DeterministicProvider
from rampart.validation.inject import LocatedRunner, fill_path
from rampart.validation.web_oracles import run_sqli_oracle


class _Resp:
    def __init__(self, status, body, headers):
        self.status, self.body, self.headers = status, body, headers


class _Outcome:
    def __init__(self, executed, response):
        self.executed, self.response, self.evidence = executed, response, []

    @property
    def status(self):
        return getattr(self.response, "status", None)

    @property
    def body(self):
        return getattr(self.response, "body", "") or ""


class _Runner:
    engagement_id = "eng-param-locations"

    def __init__(self, port, host="127.0.0.1"):
        self.host, self.port = host, port

    def _send(self, req):
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return _Outcome(True, _Resp(r.status, r.read().decode("utf-8", "replace"), dict(r.headers)))
        except urllib.error.HTTPError as e:
            return _Outcome(True, _Resp(e.code, e.read().decode("utf-8", "replace"), dict(e.headers)))
        except Exception:  # noqa: BLE001
            return _Outcome(False, None)

    def get(self, path, session=None, query=None, headers=None, **kw):
        url = f"http://{self.host}:{self.port}{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        return self._send(urllib.request.Request(url, headers=dict(headers or {})))

    def post(self, path, json_body, session=None, headers=None, **kw):
        raw = json.dumps(json_body).encode()
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        req = urllib.request.Request(
            f"http://{self.host}:{self.port}{path}", data=raw, headers=hdrs, method="POST"
        )
        return self._send(req)


def _sql(value: str):
    """A fake concatenated query: a quote breaks it, AND 1=2 empties the result."""
    if "'" in value:
        return 500, "text/plain", 'sqlite3.OperationalError: near "\'": syntax error'
    if "1=2" in value:
        return 200, "application/json", json.dumps([])
    return 200, "application/json", json.dumps([{"id": 1, "name": "widget"}])


def _serve():
    class _H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _reply(self, status, ctype, body):
            raw = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            if parsed.path.startswith("/items/"):
                self._reply(*_sql(urllib.parse.unquote(parsed.path.rsplit("/", 1)[-1])))
                return
            self._reply(*_sql(next(iter(q.values()), "")))

        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            self._reply(*_sql(str(next(iter(body.values()), ""))))

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def decoy():
    srv = _serve()
    yield srv.server_address[1]
    srv.shutdown()


# ------------------------------------------------------------------ enumeration
def _appmodel():
    return {
        "endpoints": [
            {"id": "ep_q", "method": "GET", "path": "/search", "parameters": [{"name": "q", "in": "query"}]},
            {
                "id": "ep_b",
                "method": "POST",
                "path": "/api/users",
                "parameters": [{"name": "name", "in": "body"}],
            },
            {
                "id": "ep_p",
                "method": "GET",
                "path": "/items/{id}",
                "parameters": [{"name": "id", "in": "path"}],
            },
        ],
        "principals": [],
        "objects": [],
        "permissions": [],
    }


def test_body_and_path_parameters_are_enumerated():
    hyps = DeterministicProvider().propose_web_hypotheses(_appmodel())
    body = [h for h in hyps if h.get("param_in") == "body"]
    path = [h for h in hyps if h.get("param_in") == "path"]
    query = [h for h in hyps if h.get("param_in") == "query"]
    assert body and all(h["param_in"] == "body" for h in body)
    assert path and all(h["param_in"] == "path" for h in path)
    assert query and all(h["param_in"] == "query" for h in query)
    # a body field or a non-GET method is a state-changing probe
    assert all(h["requires_tier"] == 2 for h in body)
    assert all(h["requires_tier"] == 1 for h in query)
    assert {h["vuln_class"] for h in body} >= {"SQLI", "XSS"}


def test_fill_path_handles_templates_and_concrete_paths():
    assert fill_path("/items/{id}", "id", "7") == "/items/7"
    assert fill_path("/items/1043", "id", "7") == "/items/7"
    assert fill_path("/a/b/", "id", "7") == "/a/7/"


# ------------------------------------------------------------------ injection
def test_sqli_is_confirmed_in_a_json_body(decoy):
    hyp = {
        "endpoint_path": "/api/users",
        "selector_param": "name",
        "param_in": "body",
        "endpoint_method": "POST",
        "id": "h-body",
    }
    v = run_sqli_oracle(LocatedRunner(_Runner(decoy), hyp), hyp)
    assert v.validated, v.reasons


def test_sqli_is_confirmed_in_a_path_segment(decoy):
    hyp = {
        "endpoint_path": "/items/{id}",
        "selector_param": "id",
        "param_in": "path",
        "endpoint_method": "GET",
        "id": "h-path",
    }
    v = run_sqli_oracle(LocatedRunner(_Runner(decoy), hyp), hyp)
    assert v.validated, v.reasons


def test_query_location_is_unchanged(decoy):
    hyp = {"endpoint_path": "/search", "selector_param": "q", "param_in": "query", "id": "h-q"}
    v = run_sqli_oracle(LocatedRunner(_Runner(decoy), hyp), hyp)
    assert v.validated, v.reasons
