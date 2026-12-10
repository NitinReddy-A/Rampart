"""The SQL-injection oracle only accepts *database* error signatures.

Regression: the error regex matched the bare phrase "unterminated quoted", so a
shell answering a lone quote with "Syntax error: Unterminated quoted string" made
a command-injection endpoint report a HIGH SQL injection as well. Generic parser
and shell syntax errors are not SQL, and must not confirm.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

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


class _LiveRunner:
    engagement_id = "eng-sqli-precision"

    def __init__(self, port, host="127.0.0.1"):
        self.host, self.port = host, port

    def get(self, path, session=None, query=None, headers=None, **kw):
        url = f"http://{self.host}:{self.port}{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        try:
            with urllib.request.urlopen(urllib.request.Request(url), timeout=5) as r:
                return _Outcome(True, _Resp(r.status, r.read().decode("utf-8", "replace"), dict(r.headers)))
        except urllib.error.HTTPError as e:
            return _Outcome(True, _Resp(e.code, e.read().decode("utf-8", "replace"), dict(e.headers)))
        except Exception:  # noqa: BLE001
            return _Outcome(False, None)


def _serve(render):
    class _H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            status, ctype, body = render(q)
            raw = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def decoy(request):
    srv = _serve(request.param)
    yield srv.server_address[1]
    srv.shutdown()


def _shell_quote_error(q):
    """A shell endpoint: a lone quote is a shell parse error, not a database error."""
    val = next(iter(q.values()), "")
    if val.count("'") % 2:
        return 500, "text/plain", "sh: 1: Syntax error: Unterminated quoted string"
    return 200, "text/html", f"<html><body><pre>ping {val}</pre></body></html>"


def _generic_parser_error(q):
    """A non-SQL parser (template/JSON/YAML-ish) that says "syntax error" and nothing more."""
    val = next(iter(q.values()), "")
    if "'" in val:
        return 500, "text/plain", "Syntax error: unexpected end of input"
    return 200, "text/html", f"<html><body>ok {val}</body></html>"


def _sqlite_error(q):
    """A real concatenated SQLite query: quote breaks the statement, AND 1=2 empties the row."""
    val = next(iter(q.values()), "")
    if "'" in val:
        return 500, "text/plain", 'sqlite3.OperationalError: near "\'": syntax error'
    if "1=2" in val:
        return 200, "application/json", json.dumps([])
    return 200, "application/json", json.dumps([{"id": 1, "name": "widget"}])


def _pg_error(q):
    """A real PostgreSQL query: the driver reports its own unterminated-quote message."""
    val = next(iter(q.values()), "")
    if "'" in val:
        return 500, "text/plain", 'ERROR: unterminated quoted string at or near "\'" (line 1)'
    if "1=2" in val:
        return 200, "application/json", json.dumps([])
    return 200, "application/json", json.dumps([{"id": 1}])


_HYP = {"endpoint_path": "/q", "selector_param": "id", "id": "h-sqli"}


@pytest.mark.parametrize("decoy", [_shell_quote_error, _generic_parser_error], indirect=True)
def test_non_database_syntax_error_does_not_confirm(decoy):
    v = run_sqli_oracle(_LiveRunner(decoy), _HYP)
    assert not v.validated, f"non-SQL syntax error must not confirm SQLi: {v.reasons}"


@pytest.mark.parametrize("decoy", [_sqlite_error, _pg_error], indirect=True)
def test_real_database_errors_still_confirm(decoy):
    v = run_sqli_oracle(_LiveRunner(decoy), _HYP)
    assert v.validated, f"a genuine DB error must still confirm: {v.reasons}"
