"""Inject a probe value into the parameter's real location.

The oracles were written for query strings: each one builds ``runner.get(path, query={param: value})``.
A parameter can also live in a JSON/form body or in a path segment, and rewriting thirteen oracles
would invite a mistake in one of them. Instead this adapter sits between the validator and the
oracle and moves the single injected value to where the parameter actually is:

* ``query`` (or no location): unchanged, the original request shape;
* ``body``: the same value becomes a JSON body field on a POST;
* ``path``: the segment (or ``{param}`` placeholder) is replaced with the value.

It only rewrites a request that carries exactly the one parameter the hypothesis names, so an
oracle that builds its own path or its own body (BOLA, mass assignment) passes through untouched.
"""

from __future__ import annotations

from urllib.parse import urlencode

_BODY_LOCATIONS = ("body", "json", "form")
#: A benign value for the endpoint's other body fields. Deliberately boring: it must satisfy a
#: presence or type check without looking like an attack.
_SIBLING_VALUE = "1"


def fill_path(path: str, param: str, value: str, example: str | None = None) -> str:
    """Put ``value`` where ``param`` sits in ``path``.

    A template path (``/orders/{id}``) substitutes the placeholder. A concrete path is harder: the
    identifier is a segment that looks like the others. The crawl records the concrete segment it
    saw (``example``), so when that segment is still in the path it is the one replaced -
    ``/orders/1043/items`` becomes ``/orders/<value>/items`` rather than ``/orders/1043/<value>``.
    Without an example the last non-empty segment is used, which is where an identifier usually
    sits at the end of a path.
    """
    from urllib.parse import quote

    # A path segment cannot carry raw reserved characters (a space or a quote makes the request
    # line invalid). Encode them, but keep "/" so a traversal payload still traverses.
    value = quote(str(value), safe="/")
    token = "{" + str(param) + "}"
    path = str(path or "")
    if token in path:
        return path.replace(token, str(value))
    parts = path.split("/")
    if example:
        # The segment the crawl actually saw, and only when it is unambiguous in this path.
        hits = [i for i, seg in enumerate(parts) if seg and seg == str(example)]
        if len(hits) == 1:
            parts[hits[0]] = str(value)
            return "/".join(parts)
    for i in range(len(parts) - 1, -1, -1):
        if parts[i]:
            parts[i] = str(value)
            break
    return "/".join(parts)


class LocatedRunner:
    """A runner that routes the injected value to the parameter's declared location."""

    def __init__(self, inner, hyp: dict | None):
        self._inner = inner
        hyp = hyp or {}
        self._location = str(hyp.get("param_in") or "query").strip().lower()
        self._param = str(hyp.get("selector_param") or "")
        self._encoding = str(hyp.get("param_encoding") or "").strip().lower()
        self._example = str(hyp.get("param_example") or "")
        self._siblings = [str(n) for n in (hyp.get("param_siblings") or []) if str(n)]

    # ------------------------------------------------------------------ helpers
    def _owns(self, query) -> bool:
        return bool(self._param) and isinstance(query, dict) and list(query) == [self._param]

    # ------------------------------------------------------------------ surface
    def get(self, path, session=None, query=None, **kw):
        if not self._owns(query):
            return self._inner.get(path, session=session, query=query, **kw)
        value = query[self._param]
        if self._location == "path":
            filled = fill_path(path, self._param, value, example=self._example)
            return self._inner.get(filled, session=session, **kw)
        if self._location in _BODY_LOCATIONS:
            # The endpoint's other fields travel with the probe, filled with a benign value, so a
            # request that validates its whole body still reaches the field under test.
            fields = dict.fromkeys(self._siblings, _SIBLING_VALUE)
            fields[self._param] = value
            if self._encoding == "form":
                # The endpoint reads urlencoded fields; a JSON body would be ignored and the
                # probe would never reach the sink.
                return self._inner.post(
                    path,
                    urlencode(fields),
                    session=session,
                    content_type="application/x-www-form-urlencoded",
                    **kw,
                )
            return self._inner.post(path, fields, session=session, **kw)
        return self._inner.get(path, session=session, query=query, **kw)

    def post(self, path, json_body, **kw):
        return self._inner.post(path, json_body, **kw)

    def __getattr__(self, name):  # host, port, scheme, engagement_id, ...
        return getattr(self._inner, name)
