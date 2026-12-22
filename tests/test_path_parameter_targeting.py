"""A path probe replaces the segment the parameter actually occupies.

A concrete path (``/orders/1043/items``) has several segments that look alike, and replacing the
last one aims the probe at ``/orders/1043/<payload>``, which is a different resource and usually a
404. The crawl records the concrete segment it saw, so that segment is the one replaced.
"""

from __future__ import annotations

from rampart.intelligence.deterministic import DeterministicProvider
from rampart.validation.inject import LocatedRunner, fill_path


class _Outcome:
    executed = True
    body = ""


class _RecordingRunner:
    def __init__(self):
        self.paths = []
        self.engagement_id = "eng-path"

    def get(self, path, session=None, query=None, **kw):
        self.paths.append(path)
        return _Outcome()


def test_a_template_path_substitutes_the_placeholder():
    assert fill_path("/orders/{id}/items", "id", "X") == "/orders/X/items"


def test_the_recorded_example_is_the_segment_replaced():
    assert fill_path("/orders/1043/items", "id", "X", example="1043") == "/orders/X/items"


def test_without_an_example_the_last_segment_is_replaced():
    # Documented fallback: an identifier at the end of a path is the common shape.
    assert fill_path("/orders/1043", "id", "X") == "/orders/X"


def test_an_ambiguous_example_falls_back_rather_than_guessing():
    # "7" appears twice: replacing the wrong one is worse than the documented fallback.
    assert fill_path("/7/items/7", "id", "X", example="7") == "/7/items/X"


def test_an_example_that_is_not_in_the_path_falls_back():
    assert fill_path("/orders/1043/items", "id", "X", example="99") == "/orders/1043/X"


def test_a_payload_is_still_percent_encoded():
    assert fill_path("/orders/1043", "id", "a b'c", example="1043") == "/orders/a%20b%27c"


def test_the_hypothesis_carries_the_recorded_example():
    appmodel = {
        "principals": [{"id": "p1", "role": "user"}],
        "endpoints": [
            {
                "id": "ep_orders",
                "method": "GET",
                "path": "/orders/1043/items",
                "parameters": [{"name": "id", "in": "path", "type": "int", "example": "1043"}],
            }
        ],
    }
    hyps = DeterministicProvider().propose_web_hypotheses(appmodel)
    path_hyps = [h for h in hyps if h.get("param_in") == "path"]
    assert path_hyps
    assert all(h["param_example"] == "1043" for h in path_hyps)


def test_the_probe_is_sent_to_the_segment_the_parameter_occupies():
    inner = _RecordingRunner()
    runner = LocatedRunner(
        inner,
        {"param_in": "path", "selector_param": "id", "param_example": "1043"},
    )
    runner.get("/orders/1043/items", query={"id": "1"}, session=None)
    assert inner.paths == ["/orders/1/items"]
