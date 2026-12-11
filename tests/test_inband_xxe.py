"""In-band XXE: a parsed external entity leaks file content back in the response.

No collaborator needed, so this is the path for an endpoint that echoes the parsed document.
Confirmation requires a real file-content signature in the probe response, the same document with
an *internal* entity not leaking it, and 2 reproductions.
"""

from __future__ import annotations

from rampart.intelligence.deterministic import DeterministicProvider
from rampart.validation.more_oracles import run_xxe_oracle

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class _Resp:
    def __init__(self, body):
        self.body = body
        self.status = 200
        self.headers = {}


class _Outcome:
    def __init__(self, body, executed=True):
        self.executed = executed
        self.response = _Resp(body) if executed else None
        self.evidence = []

    @property
    def status(self):
        return getattr(self.response, "status", None)

    @property
    def body(self):
        return getattr(self.response, "body", "") or ""


class _XxeRunner:
    """Leaks /etc/passwd only when the document declares an EXTERNAL entity (SYSTEM)."""

    engagement_id = "eng-xxe"

    def __init__(self, leaks=True, always_leaks=False):
        self.leaks = leaks
        self.always_leaks = always_leaks
        self.bodies: list[str] = []

    def post(self, path, body, **kw):
        self.bodies.append(body)
        if self.always_leaks:
            return _Outcome(f"<r>{PASSWD}</r>")
        if self.leaks and "SYSTEM" in body:
            return _Outcome(f"<r>{PASSWD}</r>")
        return _Outcome("<r>rampart-canary-value</r>")


def _hyp():
    return {"endpoint_path": "/api/import", "endpoint_method": "POST", "id": "hyp-xxe"}


def test_inband_xxe_confirms_on_file_disclosure_with_two_reproductions():
    runner = _XxeRunner()
    v = run_xxe_oracle(runner, _hyp(), reproductions=2)
    assert v.validated is True
    assert v.vuln_class == "XXE"
    assert v.reproductions == 2
    assert v.controls == {"disclosed": True, "control_clean": True}
    assert any("external entity's file content" in r for r in v.reasons)
    # the control document uses an internal entity, so it is a different request than the probe
    assert len(runner.bodies) == 4  # probe + control + 2 reproductions
    assert all(b != runner.bodies[1] for b in (runner.bodies[0], runner.bodies[2], runner.bodies[3]))


def test_inband_xxe_rejects_an_endpoint_that_always_leaks_the_file():
    # Leaks passwd whatever the entity points at: the control leaks too, so XXE is not proven.
    runner = _XxeRunner(always_leaks=True)
    v = run_xxe_oracle(runner, _hyp(), reproductions=2)
    assert v.validated is False
    assert v.controls["control_clean"] is False


def test_inband_xxe_stays_unconfirmed_without_disclosure():
    v = run_xxe_oracle(_XxeRunner(leaks=False), _hyp(), reproductions=2)
    assert v.validated is False
    assert v.reproductions == 0


def test_inband_xxe_never_confirms_on_a_reflected_payload():
    # An endpoint that echoes the document back contains the payload text, never a passwd line.
    class _Echo:
        engagement_id = "eng-echo"

        def post(self, path, body, **kw):
            return _Outcome(body)

    v = run_xxe_oracle(_Echo(), _hyp(), reproductions=2)
    assert v.validated is False


def test_xxe_hypothesis_is_planned_for_xml_shaped_post_endpoints():
    appmodel = {
        "endpoints": [
            {"id": "e1", "method": "POST", "path": "/api/import", "parameters": []},
            {"id": "e2", "method": "GET", "path": "/api/import", "parameters": []},
            {"id": "e3", "method": "POST", "path": "/api/orders", "parameters": []},
        ],
        "objects": [],
        "permissions": [],
    }
    hyps = [
        h for h in DeterministicProvider().propose_web_hypotheses(appmodel) if h.get("vuln_class") == "XXE"
    ]
    assert [h["endpoint_id"] for h in hyps] == ["e1"]  # POST + XML-shaped path only
    assert hyps[0]["requires_tier"] == 2
