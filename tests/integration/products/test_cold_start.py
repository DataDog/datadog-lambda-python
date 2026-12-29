"""Cold start tracing with the Datadog Extension present (here the fake agent).

On a sandbox's first invocation, the library sends an aws.lambda.load span for
the time spent loading the function, and aws.lambda.import spans for the modules
imported meanwhile and during that invocation. Four functions cover it:
- cold-start: loaded through datadog_lambda.handler, with
  DD_MIN_COLD_START_DURATION and DD_COLD_START_TRACE_SKIP_LIB set. Its first
  request comes through API Gateway from a traced caller; a second one reaches
  the warm sandbox. Each imports a module lazily.
- cold-start-defaults: wrapped with the decorator, with the default settings. Its
  only invocation raises.
- cold-start-idle: first invoked more than 10 seconds after the library loaded,
  which the library tags as a proactive initialization. The function sleeps to
  get there; Lambda isn't made to initialize it ahead of a request. Every import
  gets a span, but for those DD_COLD_START_TRACE_SKIP_LIB lists by default.
- cold-start-fails: its module raises when imported, so it never runs.
The modules they import (cold_start_modules/) sleep for a fixed time, so which
ones are slow enough to get a span doesn't depend on how fast Lambda is.

The first invocation's spans must arrive before the next invocation, so they
aren't only sent when Lambda thaws the sandbox again: the tests of the first
invocation only see what arrived by then.

These tests need new sandboxes, so they fail when rerun against functions that
are still warm. CI deploys fresh functions each run. test_extension_baseline.py
checks that no spans are sent with DD_COLD_START_TRACING=false."""

from __future__ import annotations

from dataclasses import replace

import pytest

import agent_log
from conftest import load_event, run_function

LOAD = "aws.lambda.load"
IMPORT = "aws.lambda.import"
MODULES = "cold_start_modules."
# The caller's trace context, sent in the first request's headers
UPSTREAM_TRACE_ID = 1234567890123456789
UPSTREAM_PARENT_ID = 987654321987654321
SAMPLING_PRIORITY_KEY = "_sampling_priority_v1"
USER_KEEP = 2
MS = 1_000_000  # in nanoseconds
# Set in serverless.yml
CONFIGURED_MIN_DURATION_MS = 50
DEFAULT_MIN_DURATION_MS = 3
# The default DD_COLD_START_TRACE_SKIP_LIB also lists ddtrace.filters, which
# current ddtrace versions don't have.
DEFAULT_SKIPPED_MODULE = "ddtrace.internal.compat"
LOAD_FAILURE = "integration-load-failure"


def _upstream_event():
    event = load_event("api-gateway-get")
    headers = {
        "x-datadog-trace-id": str(UPSTREAM_TRACE_ID),
        "x-datadog-parent-id": str(UPSTREAM_PARENT_ID),
        "x-datadog-sampling-priority": str(USER_KEEP),
    }
    event["headers"] = dict(event.get("headers") or {}, **headers)
    event["multiValueHeaders"] = dict(
        event.get("multiValueHeaders") or {}, **{k: [v] for k, v in headers.items()}
    )
    event["lazy_import"] = MODULES + "lazy_cold"
    return event


def _all_spans(records):
    return [span for trace in agent_log.all_traces(records) for span in trace]


def _cold_start_spans(records):
    return [s for s in _all_spans(records) if s["name"] in (LOAD, IMPORT)]


def _loaded(records):
    return any(s["name"] == LOAD for s in _all_spans(records))


def _lambda_span(run, label):
    request_id = run.invocations[label].request_id
    [span] = [
        s
        for s in _all_spans(run.records)
        if s["name"] == "aws.lambda" and s["meta"].get("request_id") == request_id
    ]
    return span


def _load_span(run):
    [span] = [s for s in _all_spans(run.records) if s["name"] == LOAD]
    return span


def _import_spans(run):
    return [s for s in _all_spans(run.records) if s["name"] == IMPORT]


def _import_span(run, module):
    found = [s for s in _import_spans(run) if s["resource"] == module]
    assert len(found) == 1, "expected one import span for %s, got %r" % (
        module,
        sorted(s["resource"] for s in _import_spans(run)),
    )
    return found[0]


def _end(span):
    return span["start"] + span["duration"]


def _assert_within(inner, outer):
    # ddtrace takes the end time as a float in seconds, which can round it by
    # under a microsecond.
    assert outer["start"] <= inner["start"]
    assert _end(inner) <= _end(outer) + 1000


def _ready(records, invocations):
    request_ids = {
        s["meta"].get("request_id")
        for s in _all_spans(records)
        if s["name"] == "aws.lambda"
    }
    return _loaded(records) and all(
        inv.request_id in request_ids for inv in invocations.values()
    )


@pytest.fixture(scope="module")
def cold_and_warm_runs(settings):
    """The cold-start function's run with only the records that arrived before
    the second invocation, and with all of them."""
    events = {
        "cold": _upstream_event(),
        "warm": {"lazy_import": MODULES + "lazy_warm"},
    }
    cold_records = []

    def cold_spans_arrived(records):
        # The aws.lambda and load spans are sent in separate requests, which may
        # not show up in the logs in order. The import spans come with the load
        # span.
        cold_records[:] = records
        return {LOAD, "aws.lambda"} <= {s["name"] for s in _all_spans(records)}

    full = run_function(
        settings,
        "cold-start",
        events,
        _ready,
        wait_after={"cold": cold_spans_arrived},
    )
    return replace(full, records=cold_records), full


@pytest.fixture(scope="module")
def run(cold_and_warm_runs):
    return cold_and_warm_runs[0]


@pytest.fixture(scope="module")
def full_run(cold_and_warm_runs):
    return cold_and_warm_runs[1]


@pytest.fixture(scope="module")
def defaults_run(settings):
    return run_function(
        settings,
        "cold-start-defaults",
        {"cold-raises": {}},
        _ready,
        expected_errors={"cold-raises": "RuntimeError"},
    )


@pytest.fixture(scope="module")
def idle_run(settings):
    def ready(records, invocations):
        # There are enough import spans to send in several requests, which may not
        # show up in the logs in order: also wait for the one a test looks for,
        # and for every import span's parent.
        spans = _all_spans(records)
        imports = [s for s in spans if s["name"] == IMPORT]
        return (
            _ready(records, invocations)
            and any(s["resource"] == "cold_start_modules" for s in imports)
            and {s["parent_id"] for s in imports} <= {s["span_id"] for s in spans}
        )

    events = {"idle": {"modules": [DEFAULT_SKIPPED_MODULE]}}
    return run_function(settings, "cold-start-idle", events, ready)


def _load_failure_spans(records):
    return [
        s
        for s in _all_spans(records)
        if s["name"] == "aws.lambda" and s["resource"] == "cold_start_fails"
    ]


@pytest.fixture(scope="module")
def fails_run(settings):
    return run_function(
        settings,
        "cold-start-fails",
        {"fails": {}},
        lambda records, invocations: bool(_load_failure_spans(records)),
        expected_errors={"fails": "ValueError"},
    )


FIRST_INVOCATIONS = {
    "run": "cold",
    "defaults_run": "cold-raises",
    "idle_run": "idle",
}


@pytest.fixture(params=FIRST_INVOCATIONS)
def each_run(request):
    """The run of each function that loads, with the label of its first
    invocation."""
    return request.getfixturevalue(request.param), FIRST_INVOCATIONS[request.param]


# Every function that loads


def test_load_span(each_run):
    run, _ = each_run
    span = _load_span(run)
    function_name = run.function_name
    assert span["service"] == "aws.lambda"
    assert span["resource"] == function_name
    assert span["type"] == LOAD
    assert span["error"] == 0
    assert span["meta"]["operation_name"] == LOAD
    assert span["meta"]["resource_names"] == function_name


def test_load_span_precedes_invocation(each_run):
    run, label = each_run
    load, function = _load_span(run), _lambda_span(run, label)
    assert load["parent_id"] == function["span_id"]
    # At least the 100 ms cold_start_modules.child takes
    assert load["duration"] >= 100 * MS
    assert _end(load) <= function["start"] + 1000


def test_cold_start_spans_in_invocation_trace(each_run):
    run, label = each_run
    function = _lambda_span(run, label)
    for span in _cold_start_spans(run.records):
        assert span["trace_id"] == function["trace_id"], span


def test_import_spans_form_a_tree(each_run):
    # Each import's parent is the import it happened in, the load span, or, if
    # it happened during the invocation, the aws.lambda span.
    run, label = each_run
    function, load = _lambda_span(run, label), _load_span(run)
    parents = {s["span_id"]: s for s in _import_spans(run) + [load]}
    for span in _import_spans(run):
        if span["parent_id"] == function["span_id"]:
            assert span["start"] >= function["start"], span
        else:
            assert span["parent_id"] in parents, span
            _assert_within(span, parents[span["parent_id"]])


def test_import_span_tags(each_run):
    run, _ = each_run
    for span in _import_spans(run):
        assert span["service"] == "aws.lambda", span
        assert span["type"] == IMPORT, span
        assert span["meta"]["resource_names"] == span["resource"], span
        filename = span["meta"].get("filename") or ""
        if filename.startswith("/opt/"):
            operation = "aws.lambda.import_layer"
        elif filename.startswith("/var/lang/"):
            operation = "aws.lambda.import_runtime"
        elif filename.startswith("/var/"):
            operation = "aws.lambda.import"
        else:
            continue  # a built-in module, or one without a file
        assert span["meta"]["operation_name"] == operation, span


def test_first_invocation_tagged(each_run):
    # Lambda can initialize a sandbox ahead of the first request. The library
    # tags the invocation as a proactive initialization instead if that was more
    # than 10 seconds before, and sends the same spans.
    run, label = each_run
    meta = _lambda_span(run, label)["meta"]
    assert (
        meta.get("cold_start") == "true"
        or meta.get("proactive_initialization") == "true"
    )


# cold-start


def test_imports_nested(run):
    # The function's module imports parent, which imports child. What imports the
    # function's module is up to ddtrace, whose aws_lambda integration can do so
    # before datadog_lambda.handler does.
    function_module = _import_span(run, "cold_start")
    parent = _import_span(run, MODULES + "parent")
    child = _import_span(run, MODULES + "child")
    assert parent["parent_id"] == function_module["span_id"]
    assert child["parent_id"] == parent["span_id"]


def test_function_module_filename(run):
    meta = _import_span(run, MODULES + "child")["meta"]
    assert meta["filename"] == "/var/task/cold_start_modules/child.py"
    assert meta["operation_name"] == "aws.lambda.import"


def test_handled_import_failure_traced(run):
    # cold_start.py catches the error, and goes on loading.
    span = _import_span(run, MODULES + "broken")
    assert span["parent_id"] == _import_span(run, "cold_start")["span_id"]
    assert span["duration"] >= 100 * MS
    assert span["error"] == 0


def test_configured_min_duration(run):
    # If the setting were ignored, quick, which takes 10 ms, would get a span.
    # It may still get one if Lambda is slow enough for it to take 50 ms.
    for span in _import_spans(run):
        assert span["duration"] >= CONFIGURED_MIN_DURATION_MS * MS - 1000, span


def test_skipped_module_and_its_imports_left_out(run):
    modules = {s["resource"] for s in _import_spans(run)}
    assert MODULES + "skipped" not in modules
    assert MODULES + "skipped_child" not in modules


def test_lazy_import_under_function_span(run):
    # Not under the client span the import happened in
    function = _lambda_span(run, "cold")
    span = _import_span(run, MODULES + "lazy_cold")
    assert span["parent_id"] == function["span_id"]
    _assert_within(span, function)
    [client] = [
        s
        for s in _all_spans(run.records)
        if s["name"] == "integration.client" and s["trace_id"] == function["trace_id"]
    ]
    _assert_within(span, client)


def test_cold_start_spans_continue_upstream_trace(run):
    function = _lambda_span(run, "cold")
    [inferred] = [s for s in _all_spans(run.records) if s["name"] == "aws.apigateway"]
    assert inferred["parent_id"] == UPSTREAM_PARENT_ID
    assert function["parent_id"] == inferred["span_id"]
    assert _load_span(run)["trace_id"] == UPSTREAM_TRACE_ID


def test_cold_start_spans_keep_upstream_sampling_priority(run):
    # The library sends these spans apart from the aws.lambda span, and each
    # chunk carries its own sampling priority.
    chunks = [
        trace
        for trace in agent_log.all_traces(run.records)
        if any(s["name"] in (LOAD, IMPORT) for s in trace)
    ]
    assert chunks
    for chunk in chunks:
        priorities = {
            s["metrics"][SAMPLING_PRIORITY_KEY]
            for s in chunk
            if SAMPLING_PRIORITY_KEY in s["metrics"]
        }
        assert priorities == {USER_KEEP}


def test_no_cold_start_spans_on_warm_invocation(full_run):
    # Not told from the warm span's tags: the library also decides from the state
    # behind them whether to send cold start spans.
    sandbox_ids = {inv.response["sandbox_id"] for inv in full_run.invocations.values()}
    if len(sandbox_ids) > 1:
        pytest.skip("Lambda ran the second invocation in a new sandbox")
    warm = _lambda_span(full_run, "warm")
    assert MODULES + "lazy_warm" not in {s["resource"] for s in _import_spans(full_run)}
    assert warm["trace_id"] not in {
        s["trace_id"] for s in _cold_start_spans(full_run.records)
    }


def test_no_errors_logged(run):
    assert not [line for line in run.log_lines if "[ERROR]" in line]


# cold-start-defaults


def test_default_min_duration(defaults_run):
    # The 10 ms and 100 ms imports, and none under the default 3 ms
    load = _load_span(defaults_run)
    for module in ("quick", "child"):
        span = _import_span(defaults_run, MODULES + module)
        assert span["parent_id"] == load["span_id"]
    for span in _import_spans(defaults_run):
        assert span["duration"] >= DEFAULT_MIN_DURATION_MS * MS - 1000, span


def test_layer_import_traced(defaults_run):
    # Standard library imports are labelled import_runtime, which
    # test_import_span_tags checks if any is slow enough to get a span. That
    # varies, so none is required here.
    span = _import_span(defaults_run, "datadog_lambda.patch")
    assert span["meta"]["operation_name"] == "aws.lambda.import_layer"


def test_cold_start_spans_sent_when_handler_raises(defaults_run):
    assert _lambda_span(defaults_run, "cold-raises")["error"] == 1
    assert _load_span(defaults_run)["error"] == 0


# cold-start-idle


def test_tagged_as_proactive_initialization(idle_run):
    meta = _lambda_span(idle_run, "idle")["meta"]
    assert meta.get("proactive_initialization") == "true"
    assert meta.get("cold_start") == "false"


def test_load_span_excludes_idle_time(idle_run):
    # The load span ends with the last import before the 11-second sleep, not with
    # the one during the invocation.
    function = _lambda_span(idle_run, "idle")
    lazy = _import_span(idle_run, MODULES + "lazy_cold")
    assert lazy["parent_id"] == function["span_id"]
    assert function["start"] - _end(_load_span(idle_run)) >= 10_000 * MS


def test_default_skipped_module_left_out(idle_run):
    assert idle_run.invocations["idle"].response == {
        "imported": [DEFAULT_SKIPPED_MODULE]
    }
    modules = {s["resource"] for s in _import_spans(idle_run)}
    assert DEFAULT_SKIPPED_MODULE not in modules
    # An empty package: it isn't left out for being fast to import
    assert "cold_start_modules" in modules


# cold-start-fails


def test_load_failure_sends_error_span(fails_run):
    # Lambda initializes the function again after a failure, so there can be
    # more than one.
    for span in _load_failure_spans(fails_run.records):
        assert span["error"] == 1
        assert span["service"] == "aws.lambda"
        assert span["meta"]["error.type"] == "ValueError"
        assert span["meta"]["error.message"] == LOAD_FAILURE
        assert "cold_start_modules/broken.py" in span["meta"]["error.stack"]
        # From the start of the import, which takes 100 ms to fail
        assert span["duration"] >= 100 * MS


def test_no_cold_start_spans_on_load_failure(fails_run):
    # They're sent at the end of an invocation, which never starts.
    assert not _cold_start_spans(fails_run.records)
