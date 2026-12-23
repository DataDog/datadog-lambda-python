"""Exception Replay with the Datadog Extension present (here the fake agent).

With DD_EXCEPTION_REPLAY_ENABLED, the library enables Exception Replay when the
wrapper is created, and forces an upload of captured snapshots after each
invocation. The function is invoked once successfully, then once with an
error that escapes the handler. The tests check the snapshots of the
exception's frames, with their arguments and locals, and that the failing
invocation's aws.lambda span links to them.

The failing invocation runs last: its snapshots arrive only if the library
uploads them before Lambda freezes the sandbox.

Exception Replay captures an exception at a given location once an hour per
process, so a rerun that reaches a warm sandbox within the hour captures
nothing. CI deploys a fresh function each run."""

from __future__ import annotations

import pytest

import agent_log
import debugger_events
from conftest import run_function

FUNCTION_KEY = "exception-replay"
SERVICE = "integration-tests-python"
EVENTS = {
    "succeeds": {"label": "succeeds", "numerator": 6, "denominator": 3},
    # Must stay last (see the module docstring)
    "raises": {"label": "raises", "numerator": 6, "denominator": 0},
}
# Functions in exception_replay.py the exception passes through
USER_FRAMES = ("compute_ratio", "handle")
DEBUG_INFO_TAG = "error.debug_info_captured"


def _lambda_trace(run, label):
    request_id = run.invocations[label].request_id
    for trace in agent_log.all_traces(run.records):
        for span in trace:
            if (
                span["name"] == "aws.lambda"
                and span["meta"].get("request_id") == request_id
            ):
                return trace, span
    raise AssertionError("no aws.lambda span for %s (%s)" % (label, request_id))


def _lambda_span(run, label):
    return _lambda_trace(run, label)[1]


def _full_trace_id(trace):
    # Trace payloads hold the low 64 bits of the trace ID; the library tags the
    # chunk's first span with the high 64 bits, when not zero.
    [high] = {s["meta"].get("_dd.p.tid") for s in trace} - {None} or {"0"}
    return (int(high, 16) << 64) | trace[0]["trace_id"]


def _snapshot(run, function):
    events = [
        e
        for e in debugger_events.all_snapshot_events(run.records)
        if debugger_events.frame_function(e) == function
    ]
    [event] = events
    return event


@pytest.fixture(scope="module")
def run(settings):
    def ready(records, invocations):
        functions = {
            debugger_events.frame_function(e)
            for e in debugger_events.all_snapshot_events(records)
        }
        request_ids = {
            span["meta"].get("request_id")
            for trace in agent_log.all_traces(records)
            for span in trace
            if span["name"] == "aws.lambda"
        }
        return set(USER_FRAMES) <= functions and all(
            inv.request_id in request_ids for inv in invocations.values()
        )

    return run_function(
        settings, FUNCTION_KEY, EVENTS, ready, expected_errors={"raises"}
    )


def test_invocation_failed(run):
    response = run.invocations["raises"].response
    assert response["errorType"] == "ZeroDivisionError"


def test_snapshots_uploaded_to_debugger_endpoint(run):
    # The endpoint the extension's /info advertises
    paths = {
        r.path
        for r in debugger_events.debugger_requests(run.records)
        if debugger_events.snapshot_events(r)
    }
    assert paths == {"/debugger/v2/input"}


def test_raising_frame_captured(run):
    capture = debugger_events.frame_capture(_snapshot(run, "compute_ratio"))
    arguments, local_vars = capture["arguments"], capture["locals"]
    assert debugger_events.captured_value(arguments, "numerator") == "6"
    assert debugger_events.captured_value(arguments, "denominator") == "0"
    assert (
        debugger_events.captured_value(local_vars, "ratio_label")
        == "'integration-ratio'"
    )
    assert capture["throwable"]["type"] == "ZeroDivisionError"


def test_handler_frame_captured(run):
    capture = debugger_events.frame_capture(_snapshot(run, "handle"))
    # Ties the snapshot to the failing invocation's event
    assert (
        debugger_events.captured_value(capture["locals"], "request_marker")
        == "'marker-raises'"
    )


@pytest.mark.parametrize("function", USER_FRAMES)
def test_snapshot_linked_to_invocation_span(run, function):
    event = _snapshot(run, function)
    trace, span = _lambda_trace(run, "raises")
    assert event["service"] == SERVICE
    assert event["ddsource"] == "dd_debugger"
    assert event["dd"]["span_id"] == str(span["span_id"])
    assert int(event["dd"]["trace_id"], 16) == _full_trace_id(trace)


def test_span_tagged_with_snapshots(run):
    meta = _lambda_span(run, "raises")["meta"]
    assert meta.get(DEBUG_INFO_TAG) == "true"
    assert meta.get("error.type", "").endswith("ZeroDivisionError")
    exception_id = meta.get("_dd.debug.error.exception_capture_id")
    assert exception_id
    # Each captured frame N is tagged with its snapshot's ID.
    snapshot_ids = {
        v
        for k, v in meta.items()
        if k.startswith("_dd.debug.error.") and k.endswith(".snapshot_id")
    }
    for function in USER_FRAMES:
        snapshot = _snapshot(run, function)["debugger"]["snapshot"]
        assert snapshot["exceptionId"] == exception_id
        assert snapshot["id"] in snapshot_ids


def test_successful_invocation_not_captured(run):
    assert DEBUG_INFO_TAG not in _lambda_span(run, "succeeds")["meta"]


def test_no_unexpected_errors_logged(run):
    # Only the Lambda runtime's entry for the failing invocation's error, which
    # starts with its type and message. Anything else that mentions the failure,
    # such as a traceback from the wrapper while the error propagates, counts.
    response = run.invocations["raises"].response
    runtime_error = "[ERROR] %s: %s" % (response["errorType"], response["errorMessage"])
    errors = [
        line
        for line in run.log_lines
        if "[ERROR]" in line and not line.startswith(runtime_error)
    ]
    assert not errors
