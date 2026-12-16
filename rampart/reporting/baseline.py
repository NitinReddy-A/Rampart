"""Baseline / diff mode: fail a CI gate on NEW findings, not on inherited ones.

Nobody turns on a gate that blocks on the debt a repository already has. A baseline is the set of
finding fingerprints recorded from an earlier run; a later run compares against it and reports
what is new, what was already known and what has disappeared.

The fingerprint must survive everything that changes between runs (finding id, timestamps,
evidence hashes, engagement id) and still separate two genuinely different bugs on the same
endpoint, so it is built from the vulnerability class, the endpoint, the parameter, and the
finding's own dedupe key when the engine set one.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..util import now_iso, sha256_hex
from .status import is_confirmed

#: v2 derives the endpoint from the URL's path, so a baseline survives the target's port or
#: scheme changing. v3 records whether each entry was a confirmed finding or a dropped candidate,
#: so a candidate can no longer mask a later real finding. Older versions are refused rather than
#: silently mismatching.
BASELINE_VERSION = 3


def _endpoint_of(finding) -> tuple[str, str]:
    """(path, parameter) for a finding, whether it is a dataclass or a report dict.

    Findings record their endpoint as a full URL (``http://host:port/api/x``), and a scan of the
    same target on another port, or over https instead of http, is the same endpoint. Only the
    path identifies it, so the scheme, host and port are dropped here; keeping them made every
    finding "new" whenever a CI target moved off a fixed port.

    The query string goes with them, and every value is split the same way whether it is a full
    URL or a bare path, so the two agree: two findings that differ only in query parameters share
    a fingerprint. A parameter-level bug is already separated by the parameter name below and by
    the engine's dedupe key, so this collapses duplicates rather than distinct bugs.
    """
    ep = finding.get("endpoint") if isinstance(finding, dict) else getattr(finding, "endpoint", None)
    ep = ep or {}
    raw = str(ep.get("path") or ep.get("url") or ep.get("endpoint") or "")
    path = urlsplit(raw).path if raw else ""
    param = str(ep.get("parameter") or ep.get("param") or "")
    return path or "/", param


def fingerprint(finding) -> str:
    """A stable identity for one finding across runs."""
    if isinstance(finding, dict):
        vuln_class = finding.get("vuln_class", "")
        dedupe = finding.get("dedupe_key", "")
        title = finding.get("title", "")
    else:
        vuln_class = getattr(finding, "vuln_class", "")
        dedupe = getattr(finding, "dedupe_key", "")
        title = getattr(finding, "title", "")
    path, param = _endpoint_of(finding)
    if dedupe:
        basis = f"{vuln_class}|{dedupe}"
    else:
        basis = f"{vuln_class}|{path}|{param}|{title}"
    return sha256_hex(basis)[:32]


@dataclass
class Baseline:
    entries: list[dict] = field(default_factory=list)
    created_at: str = field(default_factory=now_iso)
    version: int = BASELINE_VERSION

    @classmethod
    def from_findings(cls, findings) -> Baseline:
        """Record every finding the run produced, marked confirmed or dropped.

        Both are recorded, for different reasons: a confirmed one is debt the repository has, and
        a dropped candidate is remembered so that if a later run confirms it on retest the gate can
        call it a promotion instead of a new finding. Only the confirmed ones count as known.
        """
        entries = []
        for f in findings:
            path, param = _endpoint_of(f)
            entries.append(
                {
                    "fingerprint": fingerprint(f),
                    "vuln_class": (f.get("vuln_class") if isinstance(f, dict) else f.vuln_class) or "",
                    "endpoint": path,
                    "parameter": param,
                    "severity": (f.get("severity") if isinstance(f, dict) else f.severity) or "",
                    "state": "confirmed" if is_confirmed(f) else "dropped",
                }
            )
        return cls(entries=entries)

    def fingerprints(self) -> set[str]:
        """The confirmed findings the repository already has."""
        return {
            e["fingerprint"]
            for e in self.entries
            if e.get("fingerprint") and e.get("state") != "dropped"
        }

    def dropped_fingerprints(self) -> set[str]:
        """Candidates the previous run dropped: confirmed later, that is a promotion, not new."""
        return {
            e["fingerprint"] for e in self.entries if e.get("fingerprint") and e.get("state") == "dropped"
        }

    def save(self, path: str) -> str:
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        payload = {"version": self.version, "created_at": self.created_at, "entries": self.entries}
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
        return path

    @classmethod
    def load(cls, path: str) -> Baseline:
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
        if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
            raise ValueError(f"{path} is not a Rampart baseline (expected an 'entries' list)")
        version = payload.get("version", BASELINE_VERSION)
        if version != BASELINE_VERSION:
            raise ValueError(f"{path} is baseline version {version}, this build reads {BASELINE_VERSION}")
        return cls(
            entries=[e for e in payload["entries"] if isinstance(e, dict)],
            created_at=payload.get("created_at", ""),
            version=version,
        )


@dataclass
class DiffResult:
    new: list = field(default_factory=list)
    known: list = field(default_factory=list)
    promoted: list = field(default_factory=list)  # dropped last run, confirmed now on retest
    fixed: list = field(default_factory=list)  # in the baseline, not seen now

    def summary(self) -> dict:
        return {
            "new": len(self.new),
            "known": len(self.known),
            "promoted": len(self.promoted),
            "fixed": len(self.fixed),
        }


def diff(current_findings, baseline: Baseline) -> DiffResult:
    """Split the current findings into new, already-known and promoted on retest, and say what
    the baseline had that this run no longer confirms.

    Only confirmed findings are compared: a candidate that this run dropped again is not news, and
    a candidate the baseline dropped that is confirmed now is a promotion, not a regression.
    """
    known_fps = baseline.fingerprints()
    dropped_fps = baseline.dropped_fingerprints()
    seen: set[str] = set()
    result = DiffResult()
    for f in current_findings:
        if not is_confirmed(f):
            continue
        fp = fingerprint(f)
        seen.add(fp)
        if fp in known_fps:
            result.known.append(f)
        elif fp in dropped_fps:
            result.promoted.append(f)
        else:
            result.new.append(f)
    result.fixed = [
        e
        for e in baseline.entries
        if e.get("state") != "dropped" and e.get("fingerprint") not in seen
    ]
    return result
