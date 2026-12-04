"""Baseline: the library on its own (no extension), invoked once per trigger type.

Field values (every span tag, request header, and metric tag) are covered by
the structured snapshots in test_snapshots.py. The tests here check what a
snapshot cannot, because it drops IDs and run-specific values, plus a few
invariants that must hold however the snapshots are regenerated.
"""

from __future__ import annotations

import re

import pytest

from .harness.settings import EVENT_NAMES

# The handler calls https://datadoghq.com, which redirects to www.
FIRST_URL = "https://datadoghq.com/"
REDIRECT_URL = "https://www.datadoghq.com/"
# Where sync custom metrics are sent (datadogpy), traced as its own root span.
METRICS_FLUSH_PATH = "/api/v1/distribution_points"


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


# What the handler returns for each input event: the API Gateway request ID, and
# the SQS / SNS message IDs, as they appear in input_events/<name>.json. Written
# out rather than read back from the events, so a handler that mis-parses an
# event cannot also compute the expectation.
EXPECTED_RETURN_IDS = {
    "api-gateway-get": ("77375676-xmpl-4b79-853a-f982474efe18", []),
    "appsync": (None, []),
    "dynamodb": (None, []),
    "eventbridge-custom": (None, []),
    "http-api": ("FaHnXjKCGjQEJ7A=", []),
    "kinesis": (None, []),
    "s3": (None, []),
    "sns": (None, ["95df01b4-ee98-5cb9-9903-4c221d41eb5e"]),
    "sqs": (
        None,
        [
            "059f36b4-87a3-44ab-83d2-661975830a7d",
            "2e1424d4-f796-459a-8184-9c92662be6da",
        ],
    ),
    "websocket": ("Fc5S3EvdGjQFtsQ=", []),
}


def test_expected_return_ids_cover_every_event():
    assert sorted(EXPECTED_RETURN_IDS) == EVENT_NAMES


def test_return_value(case):
    _, event_name, inv = case
    request_id, record_ids = EXPECTED_RETURN_IDS[event_name]

    assert inv.function_error is None, inv.response
    assert inv.response == {
        "statusCode": 200,
        "body": {
            "message": "hello, dog!",
            "request_id": request_id,
            "event_record_ids": record_ids,
        },
    }


# Log lines a change legitimately adds, as regexes matched with re.search.
# Lambda platform lines are already filtered out by _PLATFORM_LINE_RES in
# harness/logs.py; add library or handler output here, not to a snapshot file.
ALLOWED_LOG_LINES = [re.compile(p) for p in ()]


def test_no_unexpected_log_lines(case):
    """Nothing unexpected in the logs: no warnings, prints, or tracebacks, beyond
    the Lambda platform lines the harness already ignores and ALLOWED_LOG_LINES."""
    _, _, inv = case
    unexpected = [
        line
        for line in inv.logs.unexpected_lines()
        if not any(r.search(line) for r in ALLOWED_LOG_LINES)
    ]
    assert unexpected == []


def test_cold_start_tags(case):
    """The cold_start tags are normalized out of the snapshots, so they are
    checked here against the invocation order and what Lambda reports.

    Lambda leaves Init Duration out of REPORT for proactively initialized
    environments, so its absence does not mean a warm start. Its presence (or
    init-phase log lines) does mean a fresh environment, which Lambda may also
    use for a later invocation."""
    _, event_name, inv = case
    new_environment = inv.logs.report.init_duration_ms is not None or bool(
        inv.logs.init_lines
    )
    cold = event_name == EVENT_NAMES[0] or new_environment
    assert _function_span(inv).meta.get("cold_start") == str(cold).lower()
    (enhanced,) = inv.logs.metrics_named("aws.lambda.enhanced.invocations")
    assert enhanced.tag("cold_start") == str(cold).lower()


def test_dynamodb_stream_metric_only_for_dynamodb_event(case):
    # Only the DynamoDB event emits this metric; it is left out of the
    # per-function metrics snapshot, so its value and tags are checked here.
    _, event_name, inv = case
    found = inv.logs.metrics_named("datadog.serverless.dynamodb.stream.type")
    if event_name != "dynamodb":
        assert found == []
        return
    assert len(found) == 1, found
    (metric,) = found
    assert metric.value == 1
    # The layer tag is the one every metric carries, which the metrics
    # snapshot already pins down.
    (enhanced,) = inv.logs.metrics_named("aws.lambda.enhanced.invocations")
    layer = enhanced.tag("dd_lambda_layer")
    assert layer is not None
    assert metric.tags == [
        "streamtype:NEW_AND_OLD_IMAGES",
        "dd_lambda_layer:" + layer,
    ]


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
