"""A single out-of-band callback is not proof: something other than the tested parameter can
fetch a URL (a crawler, a shared egress proxy, another scanner aimed at the same collaborator).
Both blind scanners must see a SECOND, independently injected token call back before they
confirm, and must stay silent when only the first one fires."""

from __future__ import annotations

from types import SimpleNamespace

from rampart.oob.blind import blind_ssrf_scan, blind_xxe_scan


class _FakeCollaborator:
    """Issues tokens; ``fire`` decides which of them ever get called back."""

    is_loopback = True

    def __init__(self, fire):
        self._n = 0
        self._fire = fire
        self.tokens: list[str] = []

    def new_token(self):
        self._n += 1
        tok = f"tok{self._n:03d}"
        self.tokens.append(tok)
        return tok, f"http://127.0.0.1:9/{tok}"

    def wait_for(self, token, timeout=3.0, interval=0.1):
        return self._fire(self.tokens.index(token), len(self.tokens))


class _Resp:
    def __init__(self):
        self.executed = True
        self.status = 200
        self.body = "ok"
        self.evidence = []


class _Runner:
    engagement_id = "eng-test"

    def __init__(self):
        self.calls = []

    def get(self, path, **kw):
        self.calls.append(("GET", path, kw.get("query")))
        return _Resp()

    def post(self, path, body, **kw):
        self.calls.append(("POST", path, body))
        return _Resp()


def _appmodel_ssrf():
    return SimpleNamespace(
        endpoints=[
            SimpleNamespace(method="GET", path="/api/webhook", parameters=[{"in": "query", "name": "url"}])
        ]
    )


def _appmodel_xxe():
    return SimpleNamespace(endpoints=[SimpleNamespace(method="POST", path="/api/import", parameters=[])])


TARGET = "http://127.0.0.1:8080"


def test_ssrf_requires_two_independent_callbacks():
    # Token 0 fires, token 1 (the never-injected control) does not, token 2 (the reproduction)
    # does: two independent callbacks -> confirmed.
    c = _FakeCollaborator(lambda i, _n: i != 1)
    findings = blind_ssrf_scan(_Runner(), c, _appmodel_ssrf(), TARGET, timeout=0.01)
    assert len(findings) == 1
    f = findings[0]
    assert f.confidence == "confirmed"
    assert f.verification.reproductions == 2


def test_ssrf_stays_silent_when_only_the_first_token_fires():
    # Only the first injection is ever called back: exactly the shape of a third party fetching
    # the URL, so this must NOT be reported as a confirmed blind SSRF.
    c = _FakeCollaborator(lambda i, _n: i == 0)
    findings = blind_ssrf_scan(_Runner(), c, _appmodel_ssrf(), TARGET, timeout=0.01)
    assert findings == []


def test_xxe_requires_two_independent_callbacks():
    c = _FakeCollaborator(lambda i, _n: i != 1)
    findings = blind_xxe_scan(_Runner(), c, _appmodel_xxe(), TARGET, timeout=0.01)
    assert len(findings) == 1
    assert findings[0].verification.reproductions == 2


def test_xxe_stays_silent_when_only_the_first_token_fires():
    c = _FakeCollaborator(lambda i, _n: i == 0)
    findings = blind_xxe_scan(_Runner(), c, _appmodel_xxe(), TARGET, timeout=0.01)
    assert findings == []


def test_xxe_reproduction_injects_a_fresh_entity_not_the_first_one():
    runner = _Runner()
    c = _FakeCollaborator(lambda i, _n: i != 1)
    blind_xxe_scan(runner, c, _appmodel_xxe(), TARGET, timeout=0.01)
    bodies = [call[2] for call in runner.calls if call[0] == "POST"]
    assert len(bodies) == 2
    assert "tok001" in bodies[0] and "tok003" in bodies[1]
    assert bodies[0] != bodies[1]
