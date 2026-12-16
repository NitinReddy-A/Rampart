"""What a baseline counts as known, and what the gate may fail on.

The gate counts confirmed findings. A baseline records the confirmed ones as known debt, and also
remembers the candidates a run dropped, for one reason only: if a later run confirms one of them on
retest, that is a promotion, not a regression, and it must not fail an unchanged target. A
confirmed finding the baseline never saw - in either state - is new, and it fails.
"""

from __future__ import annotations

from rampart.reporting.baseline import Baseline, diff, fingerprint


def _f(state="Validated", validated=True, path="/search", param="q", title="SQL injection"):
    return {
        "vuln_class": "sqli",
        "title": title,
        "severity": "high",
        "endpoint": {"path": path, "parameter": param},
        "verification": {"validated": validated},
        "state": state,
    }


def _dropped(path="/search", param="q"):
    return _f(state="Dropped", validated=False, path=path, param=param)


def test_a_dropped_candidate_is_recorded_but_is_not_known():
    base = Baseline.from_findings([_dropped()])
    assert base.fingerprints() == set()
    assert base.dropped_fingerprints() == {fingerprint(_dropped())}
    assert base.entries[0]["state"] == "dropped"


def test_a_confirmed_finding_is_known():
    base = Baseline.from_findings([_f()])
    assert base.fingerprints() == {fingerprint(_f())}
    assert base.dropped_fingerprints() == set()


def test_an_unvalidated_candidate_is_recorded_as_dropped():
    base = Baseline.from_findings([_f(state="EvidenceFound", validated=False)])
    assert base.fingerprints() == set()


def test_a_dropped_candidate_that_is_confirmed_later_is_a_promotion_not_new():
    base = Baseline.from_findings([_dropped()])
    result = diff([_f()], base)
    assert result.summary()["new"] == 0
    assert result.summary()["promoted"] == 1
    assert result.summary()["known"] == 0


def test_a_confirmed_finding_the_baseline_never_saw_is_new():
    base = Baseline.from_findings([_dropped()])
    elsewhere = _f(path="/users", param="id")
    result = diff([elsewhere], base)
    assert result.summary()["new"] == 1
    assert result.summary()["promoted"] == 0


def test_a_dropped_candidate_does_not_mask_a_different_bug_on_the_same_endpoint():
    # Same endpoint, different class: the dropped SQLi says nothing about the XXE.
    base = Baseline.from_findings([_dropped()])
    xxe = dict(_f(), vuln_class="XXE", title="XML external entity")
    result = diff([xxe], base)
    assert result.summary()["new"] == 1


def test_a_candidate_dropped_again_is_not_reported():
    base = Baseline.from_findings([_dropped()])
    result = diff([_dropped()], base)
    assert result.summary() == {"new": 0, "known": 0, "promoted": 0, "fixed": 0}


def test_a_baseline_finding_no_longer_confirmed_reads_as_fixed():
    base = Baseline.from_findings([_f()])
    result = diff([], base)
    assert result.summary()["fixed"] == 1
    assert result.summary()["new"] == 0
