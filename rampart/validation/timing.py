"""Time-based (blind) inference, with the guards a delay needs to be proof.

A slow response is not evidence on its own: the endpoint may be slow in general, a shared cache
may have gone cold, or the network may have hiccuped. An injected ``SLEEP`` is only proven when
all of the following hold, in this order:

    baseline (2 benign requests)  -> fast          the endpoint answers quickly when not attacked
    control  (2 same-shape, no sleep) -> fast      the payload's *shape* does not slow it down
    probe    (payload with sleep) -> baseline + >= 2s
    re-probe (>= 2 more samples)  -> every sample also baseline + >= 2s
    control again                 -> still fast    it was not a slow window that happened to end

Anything short of that returns ``proven=False`` with the measurements attached, so a blind class
that cannot be proven stays unconfirmed instead of becoming a timing-based guess.
"""

from __future__ import annotations

SLEEP_SECONDS = 3.0
#: A proven delay has to clear this far above the fast baseline (the injected sleep is 3s, so
#: 2s leaves room for scheduler jitter while a "slow response" of a few hundred ms cannot pass).
DELAY_MIN_MS = 2000.0
#: A baseline or control slower than this means the endpoint is too slow to time reliably.
FAST_MAX_MS = 800.0


def _ms(probe) -> float:
    return float(getattr(getattr(probe, "response", None), "duration_ms", 0.0) or 0.0)


def _get(runner, path, param, value, hid, rationale, summary):
    return runner.get(
        path,
        session=None,
        query={param: value},
        payload_class="boundary-probe",
        rationale=rationale,
        hypothesis_id=hid,
        summary=summary,
    )


def time_based_proof(
    runner,
    path: str,
    param: str,
    hid,
    *,
    label: str,
    baseline_value: str,
    control_value: str,
    sleep_payloads: list[tuple[str, str]],
    samples: int = 2,
) -> dict:
    """Try ``sleep_payloads`` ((engine_name, payload_value) pairs) and prove a real injected delay.

    Returns a dict with ``proven``, ``reasons``, ``fp``, ``evidence``, ``reproductions`` and
    ``controls`` (all the measurements), so the caller can fold it into its ``OracleVerdict``.
    """
    out = {
        "proven": False,
        "reasons": [],
        "fp": [],
        "evidence": [],
        "reproductions": 0,
        "controls": {},
    }
    bases = [
        _get(
            runner,
            path,
            param,
            baseline_value,
            hid,
            f"{label}: timing baseline {i + 1}",
            f"{label} timing baseline {i + 1}",
        )
        for i in range(2)
    ]
    out["evidence"].extend(bases)
    if not all(b.executed for b in bases):
        out["reasons"].append(f"FAIL: {label} timing branch skipped — baseline blocked by policy")
        return out
    baseline = max(_ms(b) for b in bases)
    out["controls"]["timing_baseline_ms"] = round(baseline, 1)
    if baseline > FAST_MAX_MS:
        out["reasons"].append(
            f"FAIL: {label} timing branch inconclusive — endpoint baseline {baseline:.0f}ms is too "
            f"slow to time (limit {FAST_MAX_MS:.0f}ms)"
        )
        return out

    ctrls = [
        _get(
            runner,
            path,
            param,
            control_value,
            hid,
            f"{label}: timing control {i + 1} (same shape, no sleep)",
            f"{label} timing control {i + 1}",
        )
        for i in range(2)
    ]
    out["evidence"].extend(ctrls)
    if not all(c.executed for c in ctrls):
        out["reasons"].append(f"FAIL: {label} timing branch skipped — control blocked by policy")
        return out
    control = max(_ms(c) for c in ctrls)
    out["controls"]["timing_control_ms"] = round(control, 1)
    if control > FAST_MAX_MS:
        out["reasons"].append(
            f"FAIL: {label} timing branch inconclusive — the no-sleep control took {control:.0f}ms, "
            "so a delay would not be attributable to the injected sleep"
        )
        return out

    need = max(baseline, control) + DELAY_MIN_MS
    out["controls"]["timing_need_ms"] = round(need, 1)

    fired = None
    for engine, payload in sleep_payloads:
        probe = _get(
            runner,
            path,
            param,
            payload,
            hid,
            f"{label}: time-based probe ({engine} sleep)",
            f"{label} timing probe {engine}",
        )
        out["evidence"].append(probe)
        if not probe.executed:
            continue
        elapsed = _ms(probe)
        out["fp"].append(f"{engine} sleep payload returned in {elapsed:.0f}ms (needed >= {need:.0f}ms)")
        if elapsed >= need:
            fired = (engine, payload, probe, elapsed)
            break

    if fired is None:
        out["reasons"].append(
            f"FAIL: {label} no injected sleep delayed the response past {need:.0f}ms "
            f"(baseline {baseline:.0f}ms, control {control:.0f}ms)"
        )
        return out

    engine, payload, probe, elapsed = fired
    ok = 1
    for i in range(samples):
        again = _get(
            runner,
            path,
            param,
            payload,
            hid,
            f"{label}: timing reproduction #{i + 1} ({engine})",
            f"{label} timing repro {i + 1}",
        )
        out["evidence"].append(again)
        got = _ms(again) if again.executed else 0.0
        out["fp"].append(f"reproduction #{i + 1} ({engine}) returned in {got:.0f}ms")
        if again.executed and got >= need:
            ok += 1

    after = _get(
        runner,
        path,
        param,
        control_value,
        hid,
        f"{label}: timing control after the delay",
        f"{label} timing control after",
    )
    out["evidence"].append(after)
    after_ms = _ms(after) if after.executed else FAST_MAX_MS + 1
    out["controls"]["timing_control_after_ms"] = round(after_ms, 1)
    quiet_after = after.executed and after_ms <= FAST_MAX_MS

    proven = ok >= samples + 1 and quiet_after
    out["proven"] = proven
    out["reproductions"] = ok
    out["reasons"].append(
        ("PASS" if proven else "FAIL")
        + f": injected {engine} sleep delayed the response to {elapsed:.0f}ms against a "
        f"{max(baseline, control):.0f}ms baseline, reproduced {ok - 1}/{samples} times, "
        f"and the no-sleep control returned to {after_ms:.0f}ms afterwards"
    )
    return out
