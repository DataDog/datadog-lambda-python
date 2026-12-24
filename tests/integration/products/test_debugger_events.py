"""Offline tests for the snapshot decoder in debugger_events.py."""

from __future__ import annotations

import json

import pytest

import agent_log
import debugger_events

CAPTURE = {
    "arguments": {"denominator": {"type": "int", "value": "0"}},
    "locals": {"label": {"type": "str", "value": "'x'"}},
    "throwable": {"type": "ZeroDivisionError"},
}
SNAPSHOT_EVENT = {
    "service": "svc",
    "debugger": {
        "snapshot": {
            "id": "snap-1",
            "captures": {"lines": {"5": CAPTURE}},
            "stack": [{"function": "compute_ratio"}, {"function": "handle"}],
        }
    },
}


def _upload(path, events):
    return agent_log.Record(
        kind="http", fields={"path": path}, body=json.dumps(events).encode()
    )


def test_snapshot_events():
    other = {"debugger": {"diagnostics": {}}}
    record = _upload("/debugger/v2/input", [SNAPSHOT_EVENT, other])
    trace = agent_log.Record(kind="http", fields={"path": "/v0.4/traces"})
    [event] = debugger_events.all_snapshot_events([record, trace])
    assert event == SNAPSHOT_EVENT
    assert debugger_events.frame_function(event) == "compute_ratio"
    capture = debugger_events.frame_capture(event)
    assert capture == CAPTURE
    assert debugger_events.captured_value(capture["arguments"], "denominator") == "0"
    assert debugger_events.captured_value(capture["locals"], "label") == "'x'"


def test_empty_and_dict_uploads_ignored():
    empty = agent_log.Record(
        kind="http", fields={"path": "/debugger/v1/diagnostics"}, body=b""
    )
    diag = _upload("/debugger/v1/diagnostics", {"debugger": {"diagnostics": {}}})
    assert debugger_events.all_snapshot_events([empty, diag]) == []


def test_rejected_uploads_ignored():
    # The fake agent rejects paths the extension doesn't list in /info.
    record = _upload("/debugger/v2/input", [SNAPSHOT_EVENT])
    record.fields["status"] = 404
    assert debugger_events.all_snapshot_events([record]) == []


def test_cut_off_upload_fails_clearly():
    record = _upload("/debugger/v2/input", [SNAPSHOT_EVENT])
    record.fields["truncated"] = True
    with pytest.raises(ValueError, match="cut off"):
        debugger_events.all_snapshot_events([record])
