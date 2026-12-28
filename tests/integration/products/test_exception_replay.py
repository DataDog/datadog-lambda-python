"""Exception Replay with the Datadog Extension present (here the fake agent).

With DD_EXCEPTION_REPLAY_ENABLED, the library enables Exception Replay when the
wrapper is created, and forces an upload of captured snapshots after each
invocation. The function fails on its sandbox's first invocation with a
KeyError, succeeds once, then fails with a ZeroDivisionError; both errors escape
the handler. The tests
check the snapshots of each exception's frames, with their arguments and
locals, and that each failing invocation's aws.lambda span links to them.

Each failure's snapshots arrive only if the library uploads them before Lambda
freezes the sandbox: the tests wait for the cold start's before invoking again,
and the other failure runs last. The function delays ddtrace's periodic upload
(see serverless.yml), so only the wrapper's upload at the end of the invocation
can send them.

Exception Replay captures an exception at a given location once an hour per
process, so a rerun that reaches a warm sandbox within the hour captures
nothing; and its first invocation isn't the sandbox's first. CI deploys a fresh
function each run."""

from __future__ import annotations

import time

import pytest

import agent_log
import debugger_events
from conftest import run_function

FUNCTION_KEY = "exception-replay"
SERVICE = "integration-tests-python"
EVENTS = {
    # Must stay first, to fail on the sandbox's first invocation
    "cold-raises": {"label": "cold-raises", "setting": "missing"},
    "succeeds": {"label": "succeeds", "numerator": 6, "denominator": 3},
    # Must stay last (see the module docstring)
    "raises": {"label": "raises", "numerator": 6, "denominator": 0},
}
# What exception_replay.py raises for each failing event, and the arguments and
# locals of the function that raises it
FAILURES = {
    "cold-raises": {
        "error_type": "KeyError",
        "function": "lookup_setting",
        "arguments": {"name": "'missing'"},
        "locals": {"setting_label": "'integration-setting'"},
    },
    "raises": {
        "error_type": "ZeroDivisionError",
        "function": "compute_ratio",
        "arguments": {"numerator": "6", "denominator": "0"},
        "locals": {"ratio_label": "'integration-ratio'"},
    },
}
DEBUG_INFO_TAG = "error.debug_info_captured"
# Exception Replay captures at most about one trace a second. With its jitter,
# the next capture can take up to two seconds.
CAPTURE_INTERVAL_S = 3


def _frames(label):
    """The functions in exception_replay.py the failure's exception passes
    through."""
    return (FAILURES[label]["function"], "handle")


def _lambda_traces(records):
    """The traces holding an aws.lambda span, with the span, by request ID."""
    traces = {}
    for trace in agent_log.all_traces(records):
        for span in trace:
            if span["name"] == "aws.lambda":
                traces[span["meta"].get("request_id")] = (trace, span)
    return traces


def _lambda_trace(run, label):
    request_id = run.invocations[label].request_id
    found = _lambda_traces(run.records).get(request_id)
    if found is None:
        raise AssertionError("no aws.lambda span for %s (%s)" % (label, request_id))
    return found


def _lambda_span(run, label):
    return _lambda_trace(run, label)[1]


def _trace_id(trace):
    """The trace's 128-bit ID as snapshots hold it, in 32 hex digits. Trace
    payloads hold its low 64 bits; the library tags the chunk's first span with
    the high 64 bits."""
    [high] = {s["meta"]["_dd.p.tid"] for s in trace if "_dd.p.tid" in s["meta"]}
    return high + "%016x" % trace[0]["trace_id"]


def _snapshots_in(records, trace):
    trace_id = _trace_id(trace)
    return [
        e
        for e in debugger_events.all_snapshot_events(records)
        if e.get("dd", {}).get("trace_id") == trace_id
    ]


def _frame_snapshot_ids(meta):
    """The snapshot IDs the span's per-frame tags give each function."""
    ids = {}
    for key, function in meta.items():
        if key.startswith("_dd.debug.error.") and key.endswith(".function"):
            frame_tag = key[: -len("function")]
            ids.setdefault(function, []).append(meta[frame_tag + "snapshot_id"])
    return ids


def _snapshot(run, label, function):
    trace, _ = _lambda_trace(run, label)
    events = [
        e
        for e in _snapshots_in(run.records, trace)
        if debugger_events.frame_function(e) == function
    ]
    [event] = events
    return event


def _cold_start_captured():
    """Whether the cold start's snapshots arrived, and the next capture can't be
    rate limited, from the first check on: it's made once the invocation
    returned, after the capture."""
    first_check = []

    def captured(records):
        first_check[:] = first_check or [time.monotonic()]
        functions = {
            debugger_events.frame_function(e)
            for e in debugger_events.all_snapshot_events(records)
        }
        return (
            set(_frames("cold-raises")) <= functions
            and time.monotonic() - first_check[0] >= CAPTURE_INTERVAL_S
        )

    return captured


@pytest.fixture(scope="module")
def run(settings):
    def ready(records, invocations):
        traces = _lambda_traces(records)
        if not all(inv.request_id in traces for inv in invocations.values()):
            return False
        for label in FAILURES:
            trace, _ = traces[invocations[label].request_id]
            functions = {
                debugger_events.frame_function(e) for e in _snapshots_in(records, trace)
            }
            if not set(_frames(label)) <= functions:
                return False
        return True

    return run_function(
        settings,
        FUNCTION_KEY,
        EVENTS,
        ready,
        expected_errors={label: f["error_type"] for label, f in FAILURES.items()},
        wait_after={"cold-raises": _cold_start_captured()},
    )


def _new_sandbox(span):
    """Whether the invocation was its sandbox's first: a cold start, or, when
    Lambda initialized the sandbox more than 10 seconds before, which it can do
    ahead of the first request, a proactive initialization."""
    meta = span["meta"]
    return (
        meta.get("cold_start") == "true"
        or meta.get("proactive_initialization") == "true"
    )


def test_first_failure_on_new_sandbox(run):
    assert _new_sandbox(_lambda_span(run, "cold-raises"))


def test_last_failure_on_warm_sandbox(run):
    # Lambda reuses the sandbox for the next requests, but may not: then both
    # failures ran on a first invocation, and the warm case isn't covered.
    if _new_sandbox(_lambda_span(run, "raises")):
        pytest.skip("Lambda ran the last invocation in a new sandbox")


def test_snapshots_uploaded_to_debugger_endpoint(run):
    # The endpoint the extension's /info advertises
    paths = {
        r.path
        for r in debugger_events.debugger_requests(run.records)
        if debugger_events.snapshot_events(r)
    }
    assert paths == {"/debugger/v2/input"}


@pytest.mark.parametrize("label", FAILURES)
def test_raising_frame_captured(run, label):
    failure = FAILURES[label]
    capture = debugger_events.frame_capture(_snapshot(run, label, failure["function"]))
    for name, value in failure["arguments"].items():
        assert debugger_events.captured_value(capture["arguments"], name) == value
    for name, value in failure["locals"].items():
        assert debugger_events.captured_value(capture["locals"], name) == value
    assert capture["throwable"]["type"] == failure["error_type"]


@pytest.mark.parametrize("label", FAILURES)
def test_handler_frame_captured(run, label):
    capture = debugger_events.frame_capture(_snapshot(run, label, "handle"))
    # Ties the snapshot to the failing invocation's event
    assert (
        debugger_events.captured_value(capture["locals"], "request_marker")
        == "'marker-%s'" % label
    )


@pytest.mark.parametrize(
    "label, function",
    [(label, function) for label in FAILURES for function in _frames(label)],
)
def test_snapshot_linked_to_invocation_span(run, label, function):
    event = _snapshot(run, label, function)
    trace, span = _lambda_trace(run, label)
    assert event["service"] == SERVICE
    assert event["ddsource"] == "dd_debugger"
    assert event["dd"]["span_id"] == str(span["span_id"])
    assert event["dd"]["trace_id"] == _trace_id(trace)


@pytest.mark.parametrize("label", FAILURES)
def test_span_tagged_with_snapshots(run, label):
    meta = _lambda_span(run, label)["meta"]
    assert meta.get(DEBUG_INFO_TAG) == "true"
    assert meta.get("error.type", "").endswith(FAILURES[label]["error_type"])
    exception_id = meta.get("_dd.debug.error.exception_capture_id")
    assert exception_id
    # Each captured frame N is tagged with its function and its snapshot's ID.
    frame_snapshot_ids = _frame_snapshot_ids(meta)
    for function in _frames(label):
        snapshot = _snapshot(run, label, function)["debugger"]["snapshot"]
        assert snapshot["exceptionId"] == exception_id
        assert frame_snapshot_ids.get(function) == [snapshot["id"]], function


def test_successful_invocation_not_captured(run):
    assert DEBUG_INFO_TAG not in _lambda_span(run, "succeeds")["meta"]
    # Every snapshot belongs to a failing invocation's trace.
    trace_ids = {_trace_id(_lambda_trace(run, label)[0]) for label in FAILURES}
    for event in debugger_events.all_snapshot_events(run.records):
        assert event.get("dd", {}).get("trace_id") in trace_ids, event


def test_no_unexpected_errors_logged(run):
    # Only the Lambda runtime's entries for the failing invocations' errors,
    # which start with their type and message. Anything else that mentions a
    # failure, such as a traceback from the wrapper while the error propagates,
    # counts.
    runtime_errors = tuple(
        "[ERROR] %s: %s" % (response["errorType"], response["errorMessage"])
        for response in (run.invocations[label].response for label in FAILURES)
    )
    errors = [
        line
        for line in run.log_lines
        if "[ERROR]" in line and not line.startswith(runtime_errors)
    ]
    assert not errors
