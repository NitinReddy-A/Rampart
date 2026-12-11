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

from ..util import now_iso, sha256_hex

BASELINE_VERSION = 1


def _endpoint_of(finding) -> tuple[str, str]:
    """(path, parameter) for a finding, whether it is a dataclass or a report dict."""
    ep = finding.get("endpoint") if isinstance(finding, dict) else getattr(finding, "endpoint", None)
    ep = ep or {}
    path = str(ep.get("path") or ep.get("url") or ep.get("endpoint") or "")
    param = str(ep.get("parameter") or ep.get("param") or "")
    return path, param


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
                }
            )
        return cls(entries=entries)

    def fingerprints(self) -> set[str]:
        return {e["fingerprint"] for e in self.entries if e.get("fingerprint")}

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
    fixed: list = field(default_factory=list)  # in the baseline, not seen now

    def summary(self) -> dict:
        return {"new": len(self.new), "known": len(self.known), "fixed": len(self.fixed)}


def diff(current_findings, baseline: Baseline) -> DiffResult:
    """Split the current findings into new and already-known, and say what the baseline had
    that this run no longer sees."""
    known_fps = baseline.fingerprints()
    seen: set[str] = set()
    result = DiffResult()
    for f in current_findings:
        fp = fingerprint(f)
        if fp in known_fps:
            result.known.append(f)
        else:
            result.new.append(f)
        seen.add(fp)
    result.fixed = [e for e in baseline.entries if e.get("fingerprint") not in seen]
    return result
