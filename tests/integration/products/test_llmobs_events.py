"""Offline tests for the LLM Observability decoder in llmobs_events.py."""

from __future__ import annotations

import json

import msgpack

import agent_log
import llmobs_events

EVENT = {
    "name": "call_model",
    "parent_id": "1",
    "trace_id": "llmobs-trace",
    "ml_app": "app",
    "meta": {"span": {"kind": "llm"}, "model_name": "m"},
    "metrics": {"total_tokens": 8},
}
EXPECTED = llmobs_events.Span(
    name="call_model",
    kind="llm",
    span_id="2",
    parent_id="1",
    trace_id="llmobs-trace",
    ml_app="app",
    meta={"span": {"kind": "llm"}, "model_name": "m"},
    metrics={"total_tokens": 8},
    tags={"ml_app": "app", "service": "svc"},
)


def _http(path, body):
    return agent_log.Record(kind="http", fields={"path": path}, body=body)


def test_spans_from_evp_proxy():
    # ddtrace 3.x: tags as a list, span ID in the event
    event = dict(EVENT, span_id="2", tags=["ml_app:app", "service:svc"])
    payload = [{"event_type": "span", "spans": [event]}]
    record = _http(llmobs_events.SPANS_PATH, json.dumps(payload).encode())
    assert llmobs_events.all_spans([record]) == [EXPECTED]


def test_spans_from_apm_trace():
    # ddtrace 4.x: tags as a dict, span ID from the APM span carrying the event
    event = dict(EVENT, tags={"ml_app": "app", "service": "svc"})
    apm_span = {
        "name": "call_model",
        "span_id": 2,
        "meta": {},
        "metrics": {},
        "meta_struct": {"_llmobs": msgpack.packb(event)},
    }
    record = _http("/v0.4/traces", msgpack.packb([[apm_span]]))
    assert llmobs_events.all_spans([record]) == [EXPECTED]


def test_evaluations():
    metric = {"label": "score", "join_on": {"span": {"span_id": "2"}}}
    body = {"data": {"attributes": {"metrics": [metric]}}}
    record = _http(llmobs_events.EVAL_METRIC_PATHS[1], json.dumps(body).encode())
    assert llmobs_events.all_evaluations([record]) == [metric]
