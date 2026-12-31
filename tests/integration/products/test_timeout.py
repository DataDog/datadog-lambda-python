"""Traces of invocations that time out, with the Datadog Extension present (here
the fake agent).

Lambda stops an invocation at the function's timeout, before the wrapper can finish
its spans. So ddtrace's aws_lambda integration, which the library enables, sets an
alarm for DD_APM_FLUSH_DEADLINE_MILLISECONDS before the timeout. When it goes off,
ddtrace tags the trace with an "Impending Timeout" error, finishes the spans and
sends them. Two functions cover it:
- timeout: loaded through datadog_lambda.handler, with the default deadline.
- timeout-deadline: wrapped with the decorator, with a longer deadline, which also
  leaves time to return between the alarm and the timeout.

Some tests are expected to fail, for behavior ddtrace doesn't have yet. They are
strict: they break CI once ddtrace has it, as a reminder to remove the marks, or
to limit them to the older versions if the layers for some Python versions still
have those."""

from __future__ import annotations

import pytest

import agent_log
from conftest import load_event, run_function

ERROR_TYPE = "Impending Timeout"
ERROR_MESSAGE = "Datadog detected an Impending Timeout"
STARTED_METRIC = "integration.timeout.started"
MS = 1_000_000  # in nanoseconds
DEFAULT_DEADLINE_MS = 100
# Set in serverless.yml
CONFIGURED_DEADLINE_MS = 1000
# How far from the deadline the spans can end: the handler and ddtrace read the
# remaining time at different moments, and the alarm can be handled late.
DEADLINE_TOLERANCE_MS = 50

NESTED_SPANS = {
    # name -> parent's name
    "integration.finished": "aws.lambda",
    "integration.outer": "aws.lambda",
    "integration.inner": "integration.outer",
}

TIMEOUT_EVENTS = {
    "nested": {"scenario": "nested"},
    "api-gateway": dict(load_event("api-gateway-get"), scenario="nested"),
    "asyncio": {"scenario": "asyncio"},
    "thread": {"scenario": "thread"},
    # Must stay last, to follow a timeout
    "after-timeout": {"scenario": "fast"},
}
TIMED_OUT = {"nested", "api-gateway", "asyncio", "thread"}
# No trace arrives for these (see test_trace_sent_with_concurrent_spans), so
# don't wait for one. The spans open in tasks or threads when they time out:
CONCURRENT = {
    "asyncio": ["integration.task", "integration.task"],
    "thread": ["integration.thread"],
}

DEADLINE_EVENTS = {
    # Halfway between the alarm and the timeout
    "late": {"scenario": "late", "return_with_ms_left": CONFIGURED_DEADLINE_MS // 2},
    # Must follow "late", to run in the process whose alarm went off
    "after-late": {"scenario": "fast"},
    "nested": {"scenario": "nested"},
}


def _find_trace(records, request_id):
    """The trace holding the request's aws.lambda span, and that span, or None."""
    for trace in agent_log.all_traces(records):
        for span in trace:
            if (
                span["name"] == "aws.lambda"
                and span["meta"].get("request_id") == request_id
            ):
                return trace, span
    return None


def _trace(run, label):
    request_id = run.invocations[label].request_id
    found = _find_trace(run.records, request_id)
    assert found, "no aws.lambda span for %s (%s)" % (label, request_id)
    return found


def _started_points(records, request_id):
    return [
        m
        for m in agent_log.all_metrics(records)
        if m.name == STARTED_METRIC and "request_id:" + request_id in m.tags
    ]


def _assert_timeout_error(span):
    assert span["error"] == 1
    assert span["meta"].get("error.type") == ERROR_TYPE
    assert span["meta"].get("error.message") == ERROR_MESSAGE


def _assert_no_error(trace):
    for span in trace:
        assert span["error"] == 0, span
        assert "error.type" not in span["meta"], span


def _assert_nested_spans(trace):
    by_id = {s["span_id"]: s for s in trace}
    parents = {
        s["name"]: by_id[s["parent_id"]]["name"]
        for s in trace
        if s["name"] in NESTED_SPANS
    }
    assert parents == NESTED_SPANS


def _assert_ended_at_deadline(span, deadline_ms):
    """The aws.lambda span ended deadline_ms before the timeout."""
    timeout_at = int(span["meta"]["integration.timeout_at_ns"])
    ms_before_timeout = (timeout_at - span["start"] - span["duration"]) / MS
    assert ms_before_timeout == pytest.approx(deadline_ms, abs=DEADLINE_TOLERANCE_MS)


def _missing_traces(records, invocations):
    return [
        label + " trace"
        for label, inv in invocations.items()
        if not _find_trace(records, inv.request_id)
    ]


@pytest.fixture(scope="module")
def run(settings):
    def missing(records, invocations):
        found = _missing_traces(
            records, {k: v for k, v in invocations.items() if k not in CONCURRENT}
        )
        # The metric may show up in the logs after the trace.
        if not _started_points(records, invocations["nested"].request_id):
            found.append("nested metric")
        return found

    return run_function(
        settings,
        "timeout",
        TIMEOUT_EVENTS,
        ready=lambda records, invocations: not missing(records, invocations),
        expected_timeouts=TIMED_OUT,
        missing=missing,
    )


@pytest.fixture(scope="module")
def deadline_run(settings):
    return run_function(
        settings,
        "timeout-deadline",
        DEADLINE_EVENTS,
        ready=lambda records, invocations: not _missing_traces(records, invocations),
        expected_timeouts={"nested"},
        missing=_missing_traces,
    )


def test_error_on_invocation_span(run):
    _, span = _trace(run, "nested")
    _assert_timeout_error(span)


def test_unfinished_spans_sent(run):
    trace, _ = _trace(run, "nested")
    assert len(trace) == len(NESTED_SPANS) + 1, sorted(s["name"] for s in trace)
    _assert_nested_spans(trace)


def test_default_deadline(run):
    _, span = _trace(run, "nested")
    _assert_ended_at_deadline(span, DEFAULT_DEADLINE_MS)


def test_custom_metric_sent(run):
    points = _started_points(run.records, run.invocations["nested"].request_id)
    assert [p.value for p in points] == [1]


def test_inferred_span_sent(run):
    trace, span = _trace(run, "api-gateway")
    [inferred] = [s for s in trace if s["name"] == "aws.apigateway"]
    assert span["parent_id"] == inferred["span_id"]
    _assert_nested_spans(trace)
    # On either span: see test_error_on_invocation_span_with_inferred_span
    tagged = [s for s in (inferred, span) if s["error"] or "error.type" in s["meta"]]
    assert tagged
    for tagged_span in tagged:
        _assert_timeout_error(tagged_span)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="ddtrace tags the trace's root, which is the inferred span. dd-trace-js "
    "tags aws.lambda.",
)
def test_error_on_invocation_span_with_inferred_span(run):
    _, span = _trace(run, "api-gateway")
    _assert_timeout_error(span)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="ddtrace only finishes the current span and its ancestors, and doesn't "
    "send the trace while others are open",
)
@pytest.mark.parametrize("label", sorted(CONCURRENT))
def test_trace_sent_with_concurrent_spans(run, label):
    trace, span = _trace(run, label)
    _assert_timeout_error(span)
    # Without these, aws.lambda was the only span open in its trace, which ddtrace
    # already sends.
    assert sorted(s["name"] for s in trace if s is not span) == CONCURRENT[label]


def test_no_error_after_timeout(run):
    trace, _ = _trace(run, "after-timeout")
    _assert_no_error(trace)


def test_configured_deadline(deadline_run):
    trace, span = _trace(deadline_run, "nested")
    _assert_timeout_error(span)
    _assert_nested_spans(trace)
    _assert_ended_at_deadline(span, CONFIGURED_DEADLINE_MS)


def test_error_when_returning_after_deadline(deadline_run):
    # The trace is sent when the alarm goes off, before ddtrace can know that the
    # invocation will succeed.
    assert deadline_run.invocations["late"].response["statusCode"] == 200
    _, span = _trace(deadline_run, "late")
    _assert_timeout_error(span)
    _assert_ended_at_deadline(span, CONFIGURED_DEADLINE_MS)


def test_no_error_on_next_invocation(deadline_run):
    trace, _ = _trace(deadline_run, "after-late")
    _assert_no_error(trace)
    late, after = (
        deadline_run.invocations[label].response["sandbox_id"]
        for label in ("late", "after-late")
    )
    if late != after:
        pytest.skip("Lambda didn't reuse the sandbox")


@pytest.mark.parametrize("fixture", ["run", "deadline_run"])
def test_no_errors_logged(request, fixture):
    lines = request.getfixturevalue(fixture).log_lines
    assert not [line for line in lines if "[ERROR]" in line]
