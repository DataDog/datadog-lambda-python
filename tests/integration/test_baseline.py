"""Baseline: the library on its own (no extension), invoked once per trigger type.

These replace the log and return-value snapshots of
scripts/run_integration_tests.sh with assertions on the parsed output.
"""

from __future__ import annotations

from urllib.parse import urlparse

import pytest

from .conftest import BASELINE_FUNCTIONS, EVENT_NAMES, load_event

SERVICE = "integration-tests-python"

# Per trigger: the function_trigger.event_source tag on aws.lambda, and the
# inferred span the library creates from the event (None if it creates none).
TRIGGERS = {
    "api-gateway-get": {
        "event_source": "api-gateway",
        "inferred": (
            "aws.apigateway",
            "70ixmpl4fl.execute-api.us-east-2.amazonaws.com",
            "GET /",
            "sync",
        ),
    },
    "appsync": {"event_source": None, "inferred": None},
    "dynamodb": {
        "event_source": "dynamodb",
        "inferred": (
            "aws.dynamodb",
            "ExampleTableWithStream",
            "ExampleTableWithStream",
            "async",
        ),
        "extra_metrics": ["datadog.serverless.dynamodb.stream.type"],
    },
    "eventbridge-custom": {
        "event_source": "eventbridge",
        "inferred": (
            "aws.eventbridge",
            "eventbridge.custom.event.sender",
            "eventbridge.custom.event.sender",
            "async",
        ),
    },
    "http-api": {
        "event_source": "api-gateway",
        "inferred": (
            "aws.httpapi",
            "x02yirxc7a.execute-api.eu-west-1.amazonaws.com",
            "GET /httpapi/get",
            "sync",
        ),
    },
    "kinesis": {
        "event_source": "kinesis",
        "inferred": ("aws.kinesis", "EXAMPLE", "EXAMPLE", "async"),
    },
    "s3": {
        "event_source": "s3",
        "inferred": ("aws.s3", "example-bucket", "example-bucket", "async"),
    },
    "sns": {
        "event_source": "sns",
        "inferred": ("aws.sns", "sns-lambda", "sns-lambda", "async"),
    },
    "sqs": {
        "event_source": "sqs",
        "inferred": ("aws.sqs", "my-queue", "my-queue", "async"),
    },
    "websocket": {
        "event_source": "api-gateway",
        "inferred": (
            "aws.apigateway.websocket",
            "p62c47itsb.execute-api.eu-west-1.amazonaws.com",
            "$default",
            "sync",
        ),
    },
}

CASES = [(fn, ev) for fn in BASELINE_FUNCTIONS for ev in EVENT_NAMES]
CASE_IDS = ["%s-%s" % c for c in CASES]


def test_every_input_event_has_expectations():
    assert sorted(TRIGGERS) == EVENT_NAMES


@pytest.fixture(params=CASES, ids=CASE_IDS)
def case(request, baseline_invocations):
    fn, event_name = request.param
    return fn, event_name, baseline_invocations[(fn, event_name)]


def _function_span(inv):
    spans = inv.logs.spans_named("aws.lambda")
    assert len(spans) == 1, "expected one aws.lambda span, got %r" % inv.logs.spans
    return spans[0]


def _is_cold(event_name):
    return event_name == EVENT_NAMES[0]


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


def test_cold_start(case):
    _, event_name, inv = case
    cold = _is_cold(event_name)
    assert _function_span(inv).meta.get("cold_start") == str(cold).lower()
    assert (inv.logs.report.init_duration_ms is not None) == cold


def test_function_span(case, run_settings):
    _, event_name, inv = case
    span = _function_span(inv)
    expected = TRIGGERS[event_name]

    assert span.service == SERVICE
    assert span.resource == inv.function_name
    assert span.type == "serverless"
    assert span.error == 0
    assert span.meta["span.kind"] == "server"
    assert span.meta["functionname"] == inv.function_name.lower()
    assert span.meta["function_arn"].endswith(":function:" + inv.function_name.lower())
    assert span.meta["function_version"] == "$LATEST"
    assert span.meta["request_id"] == inv.request_id
    assert span.meta.get("function_trigger.event_source") == expected["event_source"]


def test_inferred_span(case):
    _, event_name, inv = case
    expected = TRIGGERS[event_name]["inferred"]
    function_span = _function_span(inv)
    inferred = [s for s in inv.logs.spans if s.metrics.get("_dd._inferred_span") == 1]

    if expected is None:
        assert inferred == []
        # Without an inferred span, aws.lambda is the trace's local root.
        assert function_span.meta["language"] == "python"
        return

    name, service, resource, synchronicity = expected
    assert len(inferred) == 1, inferred
    span = inferred[0]
    assert (span.name, span.service, span.resource) == (name, service, resource)
    assert span.meta["_inferred_span.synchronicity"] == synchronicity
    assert span.meta["_inferred_span.tag_source"] == "self"
    # ddtrace tags the local root span, which is the inferred span here.
    assert span.meta["language"] == "python"
    # The inferred span is the parent of the function span, in the same trace.
    assert function_span.parent_id == span.span_id
    assert function_span.trace_id == span.trace_id


def test_http_client_spans(case):
    _, _, inv = case
    function_span = _function_span(inv)
    gets = [
        s
        for s in inv.logs.spans_named("requests.request")
        if s.meta.get("http.method") == "GET"
    ]
    # The handler calls https://datadoghq.com, which redirects to www.
    by_url = {s.meta["http.url"]: s for s in gets}
    assert sorted(by_url) == ["https://datadoghq.com/", "https://www.datadoghq.com/"]
    first, redirect = (
        by_url["https://datadoghq.com/"],
        by_url["https://www.datadoghq.com/"],
    )
    # requests follows the redirect inside the first send(), so the redirected
    # request's span is a child of the first request's span.
    assert first.parent_id == function_span.span_id
    assert redirect.parent_id == first.span_id
    for span in gets:
        assert span.trace_id == function_span.trace_id
        assert span.meta["span.kind"] == "client"
    assert redirect.meta["http.status_code"] == "200"

    # Trace context is propagated on the outgoing request.
    request = next(
        r for r in inv.logs.http_requests if r.url == "https://datadoghq.com/"
    )
    trace_id_hex = request.headers["traceparent"].split("-")[1]
    assert int(trace_id_hex[-16:], 16) == function_span.trace_id


def test_enhanced_invocations_metric(case, run_settings):
    _, event_name, inv = case
    metrics = inv.logs.metrics_named("aws.lambda.enhanced.invocations")
    assert len(metrics) == 1
    m = metrics[0]
    assert m.value == 1
    assert m.tag("functionname") == inv.function_name.lower()
    assert m.tag("resource") == inv.function_name.lower()
    assert m.tag("cold_start") == str(_is_cold(event_name)).lower()
    assert m.tag("runtime") == run_settings.runtime
    assert m.tag("memorysize") == "1024"
    assert m.tag("region") == run_settings.region
    assert m.tag("datadog_lambda") is not None
    assert m.tag("dd_lambda_layer").startswith("datadog-%s_" % run_settings.runtime_key)

    for extra in TRIGGERS[event_name].get("extra_metrics", []):
        assert len(inv.logs.metrics_named(extra)) == 1, extra


def _expected_custom_metrics():
    return {
        "hello.dog": (1, ["team:serverless", "role:hello"]),
        "tests.integration.count": (21, ["test:integration", "role:hello"]),
    }


def test_custom_metrics(case):
    fn, _, inv = case
    expected = _expected_custom_metrics()

    if fn == "async-metrics":
        # DD_FLUSH_TO_LOG: written to the logs, nothing sent over HTTP.
        for name, (value, tags) in expected.items():
            metrics = inv.logs.metrics_named(name)
            assert len(metrics) == 1, name
            assert metrics[0].value == value
            assert set(tags) <= set(metrics[0].tags)
        assert not [
            r
            for r in inv.logs.http_requests
            if urlparse(r.url).hostname == "api.datadoghq.com"
        ]
        return

    # Sync: not in the logs, POSTed to the distribution points API instead.
    for name in expected:
        assert inv.logs.metrics_named(name) == []
    posts = [
        r
        for r in inv.logs.http_requests
        if r.method == "POST"
        and r.url == "https://api.datadoghq.com/api/v1/distribution_points"
    ]
    assert len(posts) == 1
    assert posts[0].headers.get("DD-API-KEY")
    series = {s["metric"]: s for s in posts[0].data["series"]}
    assert sorted(series) == sorted(expected)
    for name, (value, tags) in expected.items():
        assert [p[1] for p in series[name]["points"]] == [[value]]
        assert set(tags) <= set(series[name]["tags"])
