"""Collapse concrete paths into templates so one crawl yields one endpoint per shape.

A crawl sees ``/orders/1043`` and ``/orders/1044`` as two different pages. Without this step
they stay two unrelated GET endpoints, no path parameter is ever recorded, and an IDOR check
never fires: the whole class needs a template plus the id it was built from. The original
concrete path is kept on the parameter so a probe can start from a value that already exists.
"""

from __future__ import annotations

import re

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_NUM = re.compile(r"^\d{1,18}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,64}$")
# Version-ish and slug-ish segments are not identifiers: templating them would merge unrelated
# pages ("/v1/users" -> "/{id}/users") and invent parameters that do not exist.
_KEEP = re.compile(r"^(v\d+|api|static|assets|css|js|img|images|fonts|health|healthz|ping)$", re.I)
# A four-digit year is a date, not an identifier: /2024/report is an archive page, and treating
# 2024 as an id would merge every year of that archive into one endpoint. Two-digit numbers stay
# identifiers, since /orders/7 is far more common than a month segment we could tell apart.
_YEAR = re.compile(r"^(19|20)\d{2}$")


def classify(segment: str) -> str | None:
    """Return the parameter type for an identifier-shaped segment, else None."""
    seg = (segment or "").strip()
    if not seg or _KEEP.match(seg):
        return None
    if _NUM.match(seg):
        return None if _YEAR.match(seg) else "int"
    if _UUID.match(seg):
        return "uuid"
    if _HEX.match(seg):
        return "hex"
    return None


def templatize(path: str) -> tuple[str, list[dict]]:
    """``/orders/1043/items/7`` -> (``/orders/{id}/items/{id2}``, path parameters).

    Parameters carry ``name``, ``in`` ("path"), ``type`` and ``example`` (the concrete segment
    seen in this path, which is a value that provably resolves on the target).
    """
    raw = (path or "/").split("?", 1)[0]
    parts = raw.split("/")
    params: list[dict] = []
    used: set[str] = set()
    for i, seg in enumerate(parts):
        kind = classify(seg)
        if kind is None:
            continue
        name = "id"
        n = 2
        while name in used:
            name = f"id{n}"
            n += 1
        used.add(name)
        params.append({"name": name, "in": "path", "type": kind, "example": seg})
        parts[i] = "{" + name + "}"
    return "/".join(parts) or "/", params


def template_key(path: str) -> tuple[str, list[dict]]:
    """Template plus parameters, with trailing slashes normalised so ``/a/1`` and ``/a/1/``
    are one endpoint."""
    p = path or "/"
    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/") or "/"
    return templatize(p)
