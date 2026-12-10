"""One Chromium process, many renders.

Launching a browser costs several hundred milliseconds, and a payload sweep renders the target
once per probe (probe, reproduction, negative control), so a per-probe launch makes the browser
tier spend most of its wall clock starting browsers rather than testing. The pool starts
Chromium once and hands the same browser to every render; each render still gets a fresh
context, so cookies, storage and routes never leak between probes.
"""

from __future__ import annotations

from .engine import PlaywrightDriver, _load_playwright


class BrowserPool:
    """Context manager that reuses one Chromium instance across renders."""

    def __init__(self, driver: PlaywrightDriver | None = None):
        self.driver = driver or PlaywrightDriver()
        self._pw = None
        self._browser = None
        self.launches = 0

    def __enter__(self) -> BrowserPool:
        self._pw = _load_playwright().sync_playwright().start()
        try:
            self._browser = self._pw.chromium.launch(headless=True)
        except Exception:
            # __exit__ will not run if __enter__ raises, so stop Playwright here or it leaks.
            self._pw.stop()
            self._pw = None
            raise
        self.launches += 1
        return self

    def render(self, url: str, **kwargs):
        if self._browser is None:
            raise RuntimeError("BrowserPool.render() called outside its context manager")
        return self.driver.render(url, browser=self._browser, **kwargs)

    def __exit__(self, *exc) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            self._browser = None
            if self._pw is not None:
                self._pw.stop()
                self._pw = None
