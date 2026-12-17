"""App and API Protection (AppSec) with the Datadog Extension present (here the
fake agent).

The appsec function uses the default rules shipped in the layer: the WAF loads
them, inspects HTTP requests from every trigger type the library supports, and
reports attacks on the aws.lambda span. API Security extracts request and
response schemas, the only use of the response body the library passes.

The appsec-rules function uses appsec_custom_rules.json: one rule per
input the library passes to the WAF, each matching a marker value the tests
send, so a test fails if the library stops passing that input. Its blocking
rules check the three places the library blocks: before the handler, from
inside it (BlockingException), and on the response."""

from __future__ import annotations

import copy
import json
from urllib.parse import urlencode

import pytest

import agent_log
from conftest import load_event, load_event_sample, run_function


def _without_trace_headers(event):
    """Drop incoming Datadog trace headers so event samples do not pre-set
    USER_KEEP or share a hardcoded trace ID."""
    for key in ("headers", "multiValueHeaders"):
        headers = event.get(key)
        if headers is None:
            continue
        for name in [n for n in headers if n.lower().startswith("x-datadog-")]:
            del headers[name]
    return event


# One event per request-parsing branch of asm_start_request (datadog_lambda/asm.py)
HTTP_EVENTS = {
    "api-gateway-rest": lambda: _without_trace_headers(load_event("api-gateway-get")),
    "api-gateway-http": lambda: _without_trace_headers(load_event("http-api")),
    "api-gateway-websocket": lambda: _without_trace_headers(
        load_event_sample("api-gateway-websocket-connect")
    ),
    "alb": lambda: _without_trace_headers(
        load_event_sample("application-load-balancer")
    ),
    "alb-multivalue": lambda: _without_trace_headers(
        load_event_sample("application-load-balancer-multivalue-headers")
    ),
    "function-url": lambda: _without_trace_headers(load_event_sample("lambda-url")),
}
# The query string fields AWS sends for each trigger type. The tests only set
# these, so they fail if the library reads a field the trigger doesn't send.
QUERY_FIELDS = {
    "api-gateway-rest": (
        "queryStringParameters",
        "multiValueQueryStringParameters",
    ),
    "api-gateway-http": ("queryStringParameters", "rawQueryString"),
    "api-gateway-websocket": (
        "queryStringParameters",
        "multiValueQueryStringParameters",
    ),
    "alb": ("queryStringParameters",),
    "alb-multivalue": ("multiValueQueryStringParameters",),
    "function-url": ("queryStringParameters", "rawQueryString"),
}
HTTP_NAMES = sorted(HTTP_EVENTS)

# Matches rule ua0-600-12x (Arachni security scanner) in the default rules
SCANNER_USER_AGENT = "Arachni/v1.5.1"
SCANNER_RULE_ID = "ua0-600-12x"
# Printed by appsec.py with the request ID
HANDLER_MARKER = "APPSEC_HANDLER_RAN "
# USER_KEEP: AppSec keeps traces with security events
USER_KEEP = 2


def with_header(event, name, value):
    """A copy of the event with a header set, keeping the name's existing case."""
    event = copy.deepcopy(event)
    for key in ("headers", "multiValueHeaders"):
        headers = event.get(key)
        if headers is None:
            continue
        names = [n for n in headers if n.lower() == name.lower()] or [name]
        for n in names:
            headers[n] = [value] if key == "multiValueHeaders" else value
    return event


def with_query(event, trigger, name, value):
    """A copy of the event with a query parameter, in only the fields AWS
    sends for the trigger type."""
    event = copy.deepcopy(event)
    for field in QUERY_FIELDS[trigger]:
        if field == "rawQueryString":
            event[field] = urlencode({name: value})
        elif field == "multiValueQueryStringParameters":
            event[field] = {name: [value]}
        else:
            event[field] = {name: value}
    return event


def _lambda_span(run, label):
    request_id = run.invocations[label].request_id
    for trace in agent_log.all_traces(run.records):
        for span in trace:
            if (
                span["name"] == "aws.lambda"
                and span["meta"].get("request_id") == request_id
            ):
                return trace, span
    raise AssertionError("no aws.lambda span for %s (%s)" % (label, request_id))


def _rule_ids(run, label):
    _, span = _lambda_span(run, label)
    appsec = agent_log.decode_meta_struct(span, "appsec") or {}
    return {t["rule"]["id"] for t in appsec.get("triggers", [])}


def _handler_ran(run, label):
    marker = HANDLER_MARKER + run.invocations[label].request_id
    return any(marker in line for line in run.log_lines)


def _all_traced(records, invocations):
    request_ids = {
        span["meta"].get("request_id")
        for trace in agent_log.all_traces(records)
        for span in trace
        if span["name"] == "aws.lambda"
    }
    return all(inv.request_id in request_ids for inv in invocations.values())


@pytest.fixture(scope="module")
def detection(settings):
    events = {}
    for name in HTTP_NAMES:
        event = HTTP_EVENTS[name]()
        events[name + ":clean"] = event
        events[name + ":scanner"] = with_header(event, "user-agent", SCANNER_USER_AGENT)
    # AppSec only inspects HTTP triggers.
    events["sqs"] = load_event("sqs")
    return run_function(settings, "appsec", events, _all_traced)


@pytest.fixture(scope="module")
def custom_rules(settings):
    events = {}
    for name in HTTP_NAMES:
        event = HTTP_EVENTS[name]()
        events["block-request:" + name] = with_header(
            event, "user-agent", "it-block-request"
        )
        events["query:" + name] = with_query(event, name, "probe", "it-query-marker")

    rest = HTTP_EVENTS["api-gateway-rest"]()
    events["allowed"] = rest
    body = with_header(rest, "content-type", "application/json")
    body.update(body=json.dumps({"probe": "it-body-marker"}), isBase64Encoded=False)
    events["body"] = body
    events["path-params"] = dict(rest, pathParameters={"id": "it-path-marker"})
    events["response"] = with_header(rest, "x-integration-echo", "it-response-marker")
    events["block-response"] = with_header(
        rest, "x-integration-echo", "it-block-response"
    )
    events["block-user"] = with_header(rest, "x-integration-user", "it-blocked-user")
    return run_function(settings, "appsec-rules", events, _all_traced)


# Default rules


def test_default_rules_loaded(detection):
    spans = [_lambda_span(detection, name + ":clean")[1] for name in HTTP_NAMES]
    loaded = [s["metrics"].get("_dd.appsec.event_rules.loaded") for s in spans]
    # The default rules hold hundreds of rules; a broken or partial rules.json
    # in the layer loads fewer, or reports errors.
    assert any(n and n > 100 for n in loaded), loaded
    errors = [s["metrics"].get("_dd.appsec.event_rules.error_count") for s in spans]
    assert all(not e for e in errors), errors


@pytest.mark.parametrize("name", HTTP_NAMES)
def test_clean_request_inspected(detection, name):
    label = name + ":clean"
    _, span = _lambda_span(detection, label)
    assert span["metrics"].get("_dd.appsec.enabled") == 1
    assert span["meta"].get("http.client_ip")
    assert "appsec.event" not in span["meta"]
    assert not _rule_ids(detection, label)
    assert detection.invocations[label].response["statusCode"] == 200


@pytest.mark.parametrize("name", HTTP_NAMES)
def test_scanner_detected(detection, name):
    label = name + ":scanner"
    trace, span = _lambda_span(detection, label)
    assert span["meta"].get("appsec.event") == "true"
    assert SCANNER_RULE_ID in _rule_ids(detection, label)
    priorities = [s["metrics"].get("_sampling_priority_v1") for s in trace]
    assert USER_KEEP in priorities, priorities
    # Detected, not blocked: the default rules only monitor.
    assert detection.invocations[label].response["statusCode"] == 200
    assert _handler_ran(detection, label)


# API Security needs a request's HTTP method, which WebSocket events don't have.
@pytest.mark.parametrize(
    "name", [n for n in HTTP_NAMES if n != "api-gateway-websocket"]
)
def test_api_security_schemas(detection, name):
    _, span = _lambda_span(detection, name + ":clean")
    timeouts = span["metrics"].get("_dd.appsec.waf.timeouts")
    for schema in ("req.headers", "res.headers", "res.body"):
        assert span["meta"].get("_dd.appsec.s." + schema), (schema, timeouts)


def test_non_http_event_not_inspected(detection):
    _, span = _lambda_span(detection, "sqs")
    assert "_dd.appsec.enabled" not in span["metrics"]
    assert not _rule_ids(detection, "sqs")


# Inputs passed to the WAF (custom rules)


@pytest.mark.parametrize("name", HTTP_NAMES)
def test_query_string_inspected(custom_rules, name):
    assert "it-query" in _rule_ids(custom_rules, "query:" + name)


@pytest.mark.parametrize(
    "name",
    [
        (
            pytest.param(
                n,
                marks=pytest.mark.xfail(
                    strict=True,
                    reason="Library bug: asm.py builds a WebSocket request's raw URI "
                    "from the event's path, which connect events don't have, so "
                    "the WAF never gets a raw URI for WebSocket requests.",
                ),
            )
            if n == "api-gateway-websocket"
            else n
        )
        for n in HTTP_NAMES
    ],
)
def test_raw_uri_inspected(custom_rules, name):
    # The library appends the parsed query to the raw URI it passes to the WAF.
    assert "it-uri-raw" in _rule_ids(custom_rules, "query:" + name)


def test_body_inspected(custom_rules):
    assert "it-body" in _rule_ids(custom_rules, "body")


def test_path_params_inspected(custom_rules):
    assert "it-path-params" in _rule_ids(custom_rules, "path-params")


def test_response_inspected(custom_rules):
    assert "it-response-headers" in _rule_ids(custom_rules, "response")
    assert custom_rules.invocations["response"].response["statusCode"] == 200


def test_unmatched_request_allowed(custom_rules):
    assert custom_rules.invocations["allowed"].response["statusCode"] == 200
    assert _handler_ran(custom_rules, "allowed")
    assert not _rule_ids(custom_rules, "allowed")


# Blocking (custom rules)


def _assert_blocked(run, label, rule_id, multi_value_headers=False):
    response = run.invocations[label].response
    assert response["statusCode"] == 403
    if multi_value_headers:
        assert response["multiValueHeaders"]["content-type"]
    else:
        assert response["headers"]["content-type"]
    assert response["body"]
    _, span = _lambda_span(run, label)
    assert span["meta"].get("appsec.blocked") == "true"
    assert rule_id in _rule_ids(run, label)


@pytest.mark.parametrize("name", HTTP_NAMES)
def test_request_blocked_before_handler(custom_rules, name):
    label = "block-request:" + name
    _assert_blocked(
        custom_rules,
        label,
        "it-block-request",
        multi_value_headers=(name == "alb-multivalue"),
    )
    assert not _handler_ran(custom_rules, label)


def test_request_blocked_from_handler(custom_rules):
    _assert_blocked(custom_rules, "block-user", "it-block-user")
    assert _handler_ran(custom_rules, "block-user")


def test_response_blocked(custom_rules):
    _assert_blocked(custom_rules, "block-response", "it-block-response")
    assert _handler_ran(custom_rules, "block-response")


@pytest.mark.parametrize("run_name", ["detection", "custom_rules"])
def test_no_errors_logged(request, run_name):
    run = request.getfixturevalue(run_name)
    assert not [line for line in run.log_lines if "[ERROR]" in line]
