"""The library with the Datadog Extension present (here the fake agent), and no
product enabled: traces go to the trace agent API and custom metrics to
DogStatsD, instead of to the logs or the Datadog API."""

from __future__ import annotations

import json

import pytest

import agent_log
import aws
from conftest import EVENT_NAMES, load_event, run_function

FUNCTION_KEY = "extension-baseline"
# Custom metrics extension_baseline.py sends once per invocation, tagged with
# the request ID: name -> (value, tags)
CUSTOM_METRICS = {
    "hello.dog": (1, ["team:serverless", "role:hello"]),
    "tests.integration.count": (21, ["test:integration", "role:hello"]),
}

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


def _points_for(metrics, name, request_id):
    tag = "request_id:" + request_id
    return [m for m in metrics if m.name == name and tag in m.tags]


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
            _trace_for(traces, inv.request_id)[0]
            and all(
                _points_for(metrics, name, inv.request_id) for name in CUSTOM_METRICS
            )
            for inv in invocations.values()
        )

    events = {name: load_event(name) for name in EVENT_NAMES}
    return run_function(settings, FUNCTION_KEY, events, ready)


def test_every_input_event_has_an_expectation():
    assert sorted(EXPECTED) == EVENT_NAMES


def test_fake_agent_started(settings, run):
    # The fake agent records "ready" once per sandbox, at startup. A rerun can
    # reach a warm sandbox that started before this run's logs (run.records),
    # so read the whole log group.
    lines = aws.read_log_lines(settings.region, run.function_name)
    records = agent_log.parse_records(lines)
    events = [r.fields.get("event") for r in records if r.kind == "lifecycle"]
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


@pytest.mark.parametrize("event_name", EVENT_NAMES)
@pytest.mark.parametrize("metric_name", sorted(CUSTOM_METRICS))
def test_custom_metric_sent_to_dogstatsd(run, event_name, metric_name):
    inv = run.invocations[event_name]
    points = _points_for(
        agent_log.all_metrics(run.records), metric_name, inv.request_id
    )
    assert len(points) == 1, "expected one %s point for request %s, got %r" % (
        metric_name,
        inv.request_id,
        points,
    )
    (point,) = points
    value, tags = CUSTOM_METRICS[metric_name]
    assert point.type == "d"
    assert point.value == value
    assert set(tags) <= set(point.tags)
    assert any(t.startswith("dd_lambda_layer:datadog-python") for t in point.tags)


def test_no_cold_start_spans_when_disabled(run):
    # serverless.yml sets DD_COLD_START_TRACING to false for every function but
    # those test_cold_start.py checks.
    names = {s["name"] for t in agent_log.all_traces(run.records) for s in t}
    assert not names & {"aws.lambda.load", "aws.lambda.import"}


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
