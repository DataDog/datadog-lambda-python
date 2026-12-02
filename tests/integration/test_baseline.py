"""Baseline: the library on its own (no extension), invoked once per trigger type.

Field values (every span tag, request header, and metric tag) are covered by
the structured snapshots in test_snapshots.py. The tests here check what a
snapshot cannot, because it drops IDs and run-specific values, plus a few
invariants that must hold however the snapshots are regenerated.
"""

from __future__ import annotations

import pytest

from .conftest import BASELINE_FUNCTIONS, EVENT_NAMES, load_event

CASES = [(fn, ev) for fn in BASELINE_FUNCTIONS for ev in EVENT_NAMES]
CASE_IDS = ["%s-%s" % c for c in CASES]
# The handler calls https://datadoghq.com, which redirects to www.
FIRST_URL = "https://datadoghq.com/"
REDIRECT_URL = "https://www.datadoghq.com/"
# Where sync custom metrics are sent (datadogpy), traced as its own root span.
METRICS_FLUSH_PATH = "/api/v1/distribution_points"


@pytest.fixture(params=CASES, ids=CASE_IDS)
def case(request, baseline_invocations):
    fn, event_name = request.param
    return fn, event_name, baseline_invocations[(fn, event_name)]


def _function_span(inv):
    spans = inv.logs.spans_named("aws.lambda")
    assert len(spans) == 1, "expected one aws.lambda span, got %r" % inv.logs.spans
    return spans[0]


def _request_span(inv, url):
    spans = [
        s
        for s in inv.logs.spans_named("requests.request")
        if s.meta.get("http.url") == url
    ]
    assert len(spans) == 1, "expected one requests.request span for %s" % url
    return spans[0]


def _describe_span_id(inv, span_id):
    for s in inv.logs.spans:
        if s.span_id == span_id:
            return "%s (%s)" % (s.name, s.meta.get("http.url") or s.resource)
    return "no span in this invocation"


def test_return_value(case):
    _, event_name, inv = case
    event = load_event(event_name)
    record_ids = []
    for record in event.get("Records", []):
        if record.get("messageId"):
            record_ids.append(record["messageId"])
        if record.get("Sns", {}).get("MessageId"):
            record_ids.append(record["Sns"]["MessageId"])

    assert inv.function_error is None, inv.response
    assert inv.response == {
        "statusCode": 200,
        "body": {
            "message": "hello, dog!",
            "request_id": event.get("requestContext", {}).get("requestId"),
            "event_record_ids": record_ids,
        },
    }


def test_no_errors_logged(case):
    _, _, inv = case
    assert inv.logs.error_lines() == []


def test_init_duration_only_on_cold_start(case):
    # The cold_start tag itself is in the snapshots; this ties it to what the
    # Lambda runtime reports.
    _, event_name, inv = case
    cold = event_name == EVENT_NAMES[0]
    assert (inv.logs.report.init_duration_ms is not None) == cold
    assert _function_span(inv).meta.get("cold_start") == str(cold).lower()


def test_single_trace(case):
    _, _, inv = case
    # Without the extension, custom metrics are POSTed to the Datadog API after
    # the function and inferred spans have finished (sync-metrics), so ddtrace
    # traces that call as its own root span. It is not part of the invocation's
    # trace, so leave it out. The snapshots record it as a root span.
    spans = [
        s
        for s in inv.logs.spans
        if not s.meta.get("http.url", "").endswith(METRICS_FLUSH_PATH)
    ]
    trace_ids = {s.trace_id for s in spans}
    assert len(trace_ids) == 1, "spans span %d traces: %r" % (
        len(trace_ids),
        spans,
    )


def test_span_links_by_id(case):
    """Parent links by actual span ID (snapshots only record parent labels)."""
    _, _, inv = case
    function_span = _function_span(inv)
    inferred = [s for s in inv.logs.spans if s.metrics.get("_dd._inferred_span") == 1]

    if inferred:
        assert len(inferred) == 1, inferred
        assert function_span.parent_id == inferred[0].span_id
    first = _request_span(inv, FIRST_URL)
    redirect = _request_span(inv, REDIRECT_URL)
    assert first.parent_id == function_span.span_id
    # requests follows the redirect inside the first send(), so the redirected
    # request's span is a child of the first request's span.
    assert redirect.parent_id == first.span_id


@pytest.mark.parametrize("url", [FIRST_URL, REDIRECT_URL])
def test_trace_context_propagated(case, url):
    """Each outgoing request carries the context of its own requests.request span.

    ddtrace's Session.send wrapper is outermost, so the logged headers are the
    ones it injected (for the redirect hop too)."""
    _, _, inv = case
    span = _request_span(inv, url)
    requests = [r for r in inv.logs.http_requests if r.url == url]
    assert len(requests) == 1, "expected one logged request to %s" % url
    headers = requests[0].headers

    version, trace_id_hex, parent_id_hex, flags = headers["traceparent"].split("-")
    assert version == "00"
    assert int(trace_id_hex[-16:], 16) == span.trace_id
    parent_id = int(parent_id_hex, 16)
    assert parent_id == span.span_id, "traceparent parent is %s, not %s" % (
        _describe_span_id(inv, parent_id),
        _describe_span_id(inv, span.span_id),
    )
    # Sampled, as the trace is kept.
    assert flags == "01"
    assert "p:%s" % parent_id_hex in headers["tracestate"]
