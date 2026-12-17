"""Offline tests for the trace decoder in agent_log.py. They live here rather
than in tests/ because msgpack is only installed for this suite."""

from __future__ import annotations

import msgpack

import agent_log


SPAN = {
    "service": "svc",
    "name": "aws.lambda",
    "resource": "res",
    "trace_id": 1,
    "span_id": 2,
    "parent_id": 0,
    "start": 3,
    "duration": 4,
    "error": 0,
    "meta": {"request_id": "abc"},
    "metrics": {"_sampling_priority_v1": 1},
    "type": "serverless",
}


def _trace_record(path, body):
    return agent_log.Record(kind="http", fields={"path": path}, body=body)


def test_decode_v04_traces():
    record = _trace_record("/v0.4/traces", msgpack.packb([[SPAN]]))
    assert agent_log.all_traces([record]) == [[SPAN]]


def test_decode_v05_traces():
    strings = ["", "svc", "aws.lambda", "res", "request_id", "abc"]
    strings += ["_sampling_priority_v1", "serverless"]
    span = [1, 2, 3, 1, 2, 0, 3, 4, 0, {4: 5}, {6: 1}, 7]
    record = _trace_record("/v0.5/traces", msgpack.packb([strings, [[span]]]))
    assert agent_log.all_traces([record]) == [[SPAN]]


def test_decode_meta_struct():
    # The tracer packs each meta_struct value as msgpack bytes inside the
    # msgpack trace payload.
    appsec = {"triggers": [{"rule": {"id": "rule-1"}, "rule_matches": []}]}
    span = dict(SPAN, meta_struct={"appsec": msgpack.packb(appsec)})
    record = _trace_record("/v0.4/traces", msgpack.packb([[span]]))
    [[decoded]] = agent_log.all_traces([record])
    assert agent_log.decode_meta_struct(decoded, "appsec") == appsec


def test_decode_meta_struct_missing():
    assert agent_log.decode_meta_struct(SPAN, "appsec") is None
    other = dict(SPAN, meta_struct={"_llmobs": msgpack.packb({})})
    assert agent_log.decode_meta_struct(other, "appsec") is None
