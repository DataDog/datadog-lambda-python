"""Smoke test for the fake agent: with the Datadog Extension present (here the
fake agent), the library sends its traces to the trace agent API."""

from __future__ import annotations

import pytest

from conftest import run_function

FUNCTION_KEY = "extension-baseline"


def _has_trace_for(records, request_id):
    # msgpack keeps strings as-is, so the span's request_id tag is in the body.
    return any(
        r.is_trace_request and b"aws.lambda" in r.body and request_id.encode() in r.body
        for r in records
    )


@pytest.fixture(scope="module")
def run(settings):
    def ready(records, invocations):
        inv = invocations["api-gateway-get"]
        return _has_trace_for(records, inv.request_id)

    return run_function(settings, FUNCTION_KEY, ["api-gateway-get"], ready)


def test_fake_agent_started(run):
    assert any(
        r.kind == "lifecycle" and r.fields.get("event") == "ready" for r in run.records
    )


def test_trace_sent_to_agent(run):
    inv = run.invocations["api-gateway-get"]
    assert _has_trace_for(run.records, inv.request_id)
