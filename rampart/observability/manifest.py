"""A run manifest: what each stage did, how long it took, and what it produced.

A scan that reports "no findings" is indistinguishable from a scan that silently skipped a
stage, hit a denied budget, or crashed halfway. The manifest is the answer: per stage a
status, a duration and a detail line, plus the counters that say whether the run actually
looked at anything. It is written next to the evidence so a run can be audited afterwards
without re-reading the console log.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field

from ..util import now_iso


@dataclass
class Stage:
    name: str
    status: str = "pending"  # pending | ok | error | skipped
    started_at: str | None = None
    duration_ms: int | None = None
    detail: str = ""
    error: str = ""
    _t0: float | None = field(default=None, repr=False)

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "started_at": self.started_at,
            "duration_ms": self.duration_ms,
            "detail": self.detail,
            "error": self.error,
        }


class RunManifest:
    """Record stage timings and counters for one run. Never raises on write."""

    def __init__(self, engagement_id: str = "", target: str = "", version: str = ""):
        self.engagement_id = engagement_id
        self.target = target
        self.version = version
        self.started_at = now_iso()
        self.finished_at: str | None = None
        self.stages: list[Stage] = []
        self.counters: dict = {}
        self.warnings: list[str] = []
        self._by_name: dict[str, Stage] = {}

    # -- stage bookkeeping -------------------------------------------------
    def _stage(self, name: str) -> Stage:
        st = self._by_name.get(name)
        if st is None:
            st = Stage(name=name)
            self._by_name[name] = st
            self.stages.append(st)
        return st

    def mark(self, name: str, detail: str = "") -> None:
        """Start a stage (idempotent: a second mark restarts the clock)."""
        st = self._stage(name)
        st.started_at = now_iso()
        st.status = "running"
        st._t0 = time.monotonic()
        if detail:
            st.detail = detail

    def done(self, name: str, detail: str = "") -> None:
        st = self._stage(name)
        if st._t0 is not None:
            st.duration_ms = int((time.monotonic() - st._t0) * 1000)
            st._t0 = None
        st.status = "ok"
        if detail:
            st.detail = detail

    def skip(self, name: str, detail: str = "") -> None:
        st = self._stage(name)
        st.status = "skipped"
        st.detail = detail or "skipped"

    def fail(self, name: str, error: str) -> None:
        st = self._stage(name)
        if st._t0 is not None:
            st.duration_ms = int((time.monotonic() - st._t0) * 1000)
            st._t0 = None
        st.status = "error"
        st.error = str(error)[:500]

    def warn(self, message: str) -> None:
        if message and message not in self.warnings:
            self.warnings.append(message)

    def count(self, key: str, value) -> None:
        self.counters[key] = value

    # -- output ------------------------------------------------------------
    def as_dict(self) -> dict:
        self.finished_at = self.finished_at or now_iso()
        total = sum(s.duration_ms or 0 for s in self.stages)
        return {
            "engagement_id": self.engagement_id,
            "target": self.target,
            "version": self.version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "total_stage_ms": total,
            "stages": [s.as_dict() for s in self.stages],
            "counters": dict(self.counters),
            "warnings": list(self.warnings),
        }

    def write(self, directory: str | None) -> str | None:
        """Write manifest.json into ``directory``; returns the path or None if it cannot."""
        if not directory:
            return None
        try:
            os.makedirs(directory, exist_ok=True)
            path = os.path.join(directory, "manifest.json")
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(self.as_dict(), fh, indent=2, sort_keys=True)
            return path
        except OSError:
            return None
