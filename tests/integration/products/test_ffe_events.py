"""Offline tests for the feature flag event decoder in ffe_events.py."""

from __future__ import annotations

import json

import agent_log
import ffe_events


def _http(path, payload, **fields):
    return agent_log.Record(
        kind="http", fields=dict(fields, path=path), body=json.dumps(payload).encode()
    )


def test_events_from_every_accepted_request():
    records = [
        _http(ffe_events.EXPOSURES_PATH, {"exposures": [1, 2]}),
        _http(ffe_events.EVALUATIONS_PATH, {"flagEvaluations": [3]}),
        _http(ffe_events.EXPOSURES_PATH, {"exposures": [4]}),
        _http(ffe_events.EXPOSURES_PATH, {"exposures": [5]}, status=404),
        _http(ffe_events.EVALUATIONS_PATH, {"flagEvaluations": [6]}),
    ]
    assert ffe_events.all_exposures(records) == [1, 2, 4]
    assert ffe_events.all_evaluation_counts(records) == [3, 6]
