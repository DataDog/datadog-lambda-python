"""The library with the Datadog Extension present (here the fake agent), and no
product enabled: traces go to the trace agent API and custom metrics to
DogStatsD, instead of to the logs or the Datadog API."""

from __future__ import annotations

import json

import pytest

import agent_log
from conftest import EVENT_NAMES, run_function

FUNCTION_KEY = "extension-baseline"
# Sent once per invocation by handle.py (which skips them for the drain event)
CUSTOM_METRICS = ("hello.dog", "tests.integration.count")

# Expected trigger tag and inferred span per input event (None: not set).
EXPECTED = {
    "api-gateway-get": ("api-gateway", "aws.apigateway"),
    "appsync": (None, None),
    "dynamodb": ("dynamodb", "aws.dynamodb"),
    "eventbridge-custom": ("eventbridge", "aws.eventbridge"),
    "http-api": ("api-gateway", "aws.httpapi"),
    "kinesis": ("kinesis", "aws.kinesis"),
    "s3": ("s3", "aws.s3"),
    "sns": ("sns", "aws.sns"),
    "sqs": ("sqs", "aws.sqs"),
    "websocket": ("api-gateway", "aws.apigateway.websocket"),
}


def _count(metrics, name):
    return sum(1 for m in metrics if m.name == name)


def _trace_for(traces, request_id):
    for trace in traces:
        for span in trace:
            if (
                span["name"] == "aws.lambda"
                and span["meta"].get("request_id") == request_id
            ):
                return trace, span
    return None, None


@pytest.fixture(scope="module")
def run(settings):
    def ready(records, invocations):
        traces = agent_log.all_traces(records)
        metrics = agent_log.all_metrics(records)
        return all(
            _count(metrics, name) >= len(invocations) for name in CUSTOM_METRICS
        ) and all(_trace_for(traces, inv.request_id)[0] for inv in invocations.values())

    return run_function(settings, FUNCTION_KEY, EVENT_NAMES, ready)


def test_every_input_event_has_an_expectation():
    assert sorted(EXPECTED) == EVENT_NAMES


def test_fake_agent_started(run):
    events = [r.fields.get("event") for r in run.records if r.kind == "lifecycle"]
    assert "ready" in events


def test_no_errors_logged(run):
    errors = [line for line in run.log_lines if "[ERROR]" in line]
    assert not errors


@pytest.mark.parametrize("event_name", EVENT_NAMES)
def test_trace_sent_to_agent(run, event_name):
    inv = run.invocations[event_name]
    trace, span = _trace_for(agent_log.all_traces(run.records), inv.request_id)
    assert span is not None, "no aws.lambda span for request %s" % inv.request_id

    assert span["error"] == 0
    assert span["meta"]["function_arn"].endswith(":" + run.function_name.lower())
    assert span["meta"]["span.kind"] == "server"
    assert span["meta"].get("_dd.origin") == "lambda"

    event_source, inferred_name = EXPECTED[event_name]
    assert span["meta"].get("function_trigger.event_source") == event_source

    spans_by_id = {s["span_id"]: s for s in trace}
    if inferred_name:
        inferred = [s for s in trace if s["name"] == inferred_name]
        assert inferred, "no %s span in %r" % (
            inferred_name,
            sorted(s["name"] for s in trace),
        )
        assert inferred[0]["trace_id"] == span["trace_id"]
    # The handler's outgoing HTTP call is traced as a child of aws.lambda.
    http_spans = [s for s in trace if s["name"] == "requests.request"]
    assert any(spans_by_id.get(s["parent_id"]) is span for s in http_spans)


def test_custom_metrics_sent_to_dogstatsd(run):
    metrics = agent_log.all_metrics(run.records)
    hello = [m for m in metrics if m.name == "hello.dog"]
    # Exactly one per input event: the drain invocation sends none.
    assert len(hello) == len(run.invocations)
    for metric in hello:
        assert metric.type == "d"
        assert metric.value == 1
        assert "team:serverless" in metric.tags
        assert "role:hello" in metric.tags
        assert any(t.startswith("dd_lambda_layer:datadog-python") for t in metric.tags)

    counts = [m for m in metrics if m.name == "tests.integration.count"]
    assert len(counts) == len(run.invocations)
    assert all(m.value == 21 for m in counts)


def test_enhanced_metrics_left_to_extension(run):
    # The extension emits the enhanced invocation metric itself; the library
    # sending it as well would double count.
    names = {m.name for m in agent_log.all_metrics(run.records)}
    assert "aws.lambda.enhanced.invocations" not in names


def test_metrics_not_written_to_logs(run):
    # Without the extension, metrics are printed as JSON lines like
    # {"m":"hello.dog","v":1,...}.
    for line in run.log_lines:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            assert record.get("m") not in CUSTOM_METRICS, line
