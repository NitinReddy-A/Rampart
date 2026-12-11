"""Time-based blind inference: a delay only confirms when it is the injected delay.

A slow response alone is not proof — the endpoint may be slow in general, the payload's shape may
be slow, or a slow window may simply coincide with the probe. These tests pin the guards: the
baseline must be fast, a same-shape no-sleep control must stay fast, the sleeping probe must clear
the delay threshold, every reproduction must clear it too, and the control must be fast again
afterwards.
"""

from __future__ import annotations

import pytest

from rampart.validation.more_oracles import run_cmdi_oracle
from rampart.validation.web_oracles import run_sqli_oracle

SLOW = 3100.0
FAST = 40.0


class _Resp:
    def __init__(self, body="ok", duration_ms=FAST, status=200):
        self.body = body
        self.status = status
        self.headers = {}
        self.duration_ms = duration_ms


class _Outcome:
    def __init__(self, response):
        self.executed = True
        self.response = response
        self.evidence = []

    @property
    def status(self):
        return self.response.status

    @property
    def body(self):
        return self.response.body


class _TimingRunner:
    """Scripted latencies: ``slow_for(value, n)`` decides how long each request takes."""

    engagement_id = "eng-timing"

    def __init__(self, slow_for, baseline_ms=FAST, control_ms=FAST, no_duration=False):
        self._slow_for = slow_for
        self._baseline_ms = baseline_ms
        self._control_ms = control_ms
        self._no_duration = no_duration
        self.seen: list[str] = []

    def _latency(self, value):
        self.seen.append(value)
        if "SLEEP(" in value or "pg_sleep" in value or "WAITFOR" in value or "sleep 3" in value:
            return SLOW if self._slow_for(value, len(self.seen)) else FAST
        if value.endswith("-- -") or value.endswith("; true"):
            return self._control_ms
        return self._baseline_ms

    def get(self, path, session=None, query=None, **kw):
        value = list((query or {}).values())[0]
        ms = self._latency(value)
        if self._no_duration:
            return _Outcome(_Resp())
        return _Outcome(_Resp(duration_ms=ms))


def _sqli_hyp():
    return {"endpoint_path": "/search", "selector_param": "q", "base_value": "1", "id": "hyp-1"}


def _cmdi_hyp():
    return {"endpoint_path": "/ping", "selector_param": "host", "id": "hyp-2"}


def test_sqli_time_based_confirms_when_the_sleep_is_reproducible():
    runner = _TimingRunner(lambda value, n: True)
    v = run_sqli_oracle(runner, _sqli_hyp(), reproductions=2)
    assert v.validated is True
    assert v.controls["timing_based"] is True
    assert v.controls["error_based"] is False and v.controls["boolean_based"] is False
    assert v.reproductions == 3  # the first delay plus two reproductions
    assert any("injected mysql sleep" in r for r in v.reasons)


def test_sqli_time_based_rejects_a_delay_that_does_not_repeat():
    # Only the very first sleeping probe is slow: a slow window, not an injected sleep.
    runner = _TimingRunner(lambda value, n: n <= 1)
    v = run_sqli_oracle(runner, _sqli_hyp(), reproductions=2)
    assert v.validated is False
    assert v.controls["timing_based"] is False


def test_sqli_time_based_is_inconclusive_on_a_slow_baseline():
    runner = _TimingRunner(lambda value, n: True, baseline_ms=1500.0)
    v = run_sqli_oracle(runner, _sqli_hyp(), reproductions=2)
    assert v.validated is False
    assert any("too slow to time" in r for r in v.reasons)


def test_sqli_time_based_rejects_a_slow_control():
    # The same-shape no-sleep payload is slow too, so a delay is not attributable to the sleep.
    runner = _TimingRunner(lambda value, n: True, control_ms=2000.0)
    v = run_sqli_oracle(runner, _sqli_hyp(), reproductions=2)
    assert v.validated is False
    assert any("no-sleep control took" in r for r in v.reasons)


def test_sqli_time_based_never_confirms_without_latency_measurements():
    # A probe object with no duration (an error, or a runner that does not measure) can never
    # prove a delay: 0ms is not "fast", it is "unknown".
    runner = _TimingRunner(lambda value, n: True, no_duration=True)
    v = run_sqli_oracle(runner, _sqli_hyp(), reproductions=2)
    assert v.validated is False


def test_cmdi_time_based_confirms_when_the_sleep_is_reproducible():
    runner = _TimingRunner(lambda value, n: True)
    v = run_cmdi_oracle(runner, _cmdi_hyp(), reproductions=2)
    assert v.validated is True
    assert v.controls["timing_based"] is True
    assert any("injected unix-sleep sleep" in r for r in v.reasons)


def test_cmdi_time_based_rejects_a_delay_that_does_not_repeat():
    runner = _TimingRunner(lambda value, n: n <= 1)
    v = run_cmdi_oracle(runner, _cmdi_hyp(), reproductions=2)
    assert v.validated is False


@pytest.mark.parametrize("oracle,hyp", [(run_sqli_oracle, _sqli_hyp()), (run_cmdi_oracle, _cmdi_hyp())])
def test_fast_target_stays_unconfirmed(oracle, hyp):
    v = oracle(_TimingRunner(lambda value, n: False), hyp, reproductions=2)
    assert v.validated is False
    assert v.controls["timing_based"] is False
