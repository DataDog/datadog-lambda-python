"""LLM Observability with the Datadog Extension present (here the fake agent).

With DD_LLMOBS_ENABLED, the library enables LLM Observability when the wrapper
is created, and flushes it after each invocation, including one that raises.
llmobs.py traces LLM calls three ways (see its docstring): with the SDK, through
ddtrace's Bedrock integration, and with the SDK when the call fails. The tests
check the LLM Observability spans and evaluations the library sends through the
extension, and that the spans belong to the invocation's trace.

Each invocation's data must reach the extension before the next invocation,
so it isn't only sent when Lambda thaws the sandbox again. The failing
invocation runs last: its data arrives only if the library flushes before Lambda
freezes the sandbox, even when the handler raises.

ddtrace 3.x and 4.x send the spans differently (see llmobs_events.py)."""

from __future__ import annotations

import pytest

import agent_log
import llmobs_events
from conftest import run_function

FUNCTION_KEY = "llmobs"
ML_APP = "integration-tests"
SERVICE = "integration-tests-python"
# Values set by llmobs.py
MODEL_NAME = "integration-model"
MODEL_PROVIDER = "integration-provider"
# ddtrace 3.x reports "titan-text-express-v1", 4.x the full model ID.
BEDROCK_MODEL = "titan-text-express-v1"
TOKEN_METRICS = {"input_tokens": 3, "output_tokens": 5, "total_tokens": 8}
EVAL_LABEL = "integration-score"
ERROR_EVAL_LABEL = "integration-error"
FAILURE_MESSAGE = "integration-llm-failure"
# One prompt per invocation, so each span can be matched to its invocation.
# The failing invocation must stay last (see the module docstring).
EVENTS = {
    "cold": {"mode": "sdk", "prompt": "prompt-cold"},
    "warm": {"mode": "sdk", "prompt": "prompt-warm"},
    "bedrock": {"mode": "bedrock", "prompt": "prompt-bedrock"},
    "error": {"mode": "error", "prompt": "prompt-error"},
}
SDK_LABELS = ["cold", "warm"]
WORKFLOW_LABELS = SDK_LABELS + ["error"]


def _prompt(label):
    return EVENTS[label]["prompt"]


def _input_value(span):
    return span.meta.get("input", {}).get("value")


def _workflow_span(run, label):
    for span in llmobs_events.all_spans(run.records):
        if span.kind == "workflow" and _input_value(span) == _prompt(label):
            return span
    raise AssertionError("no workflow span for %s" % label)


def _children(run, parent):
    return [
        s for s in llmobs_events.all_spans(run.records) if s.parent_id == parent.span_id
    ]


def _is_bedrock_span(span):
    messages = span.meta.get("input", {}).get("messages", [])
    return span.kind == "llm" and [m.get("content") for m in messages] == [
        _prompt("bedrock")
    ]


def _bedrock_span(run):
    for span in llmobs_events.all_spans(run.records):
        if _is_bedrock_span(span):
            return span
    raise AssertionError("no LLM span for the Bedrock call")


def _evaluations_for(run, span):
    return [
        e
        for e in llmobs_events.all_evaluations(run.records)
        if e["join_on"]["span"]["span_id"] == span.span_id
    ]


def _delivered(label):
    """Whether the records hold the invocation's LLM Observability data."""

    def delivered(records):
        spans = llmobs_events.all_spans(records)
        if label == "bedrock":
            return any(_is_bedrock_span(s) for s in spans)
        evaluated = {
            e["join_on"]["span"]["span_id"]
            for e in llmobs_events.all_evaluations(records)
        }
        child_parents = {s.parent_id for s in spans if s.kind == "llm"}
        return any(
            s.kind == "workflow"
            and _input_value(s) == _prompt(label)
            and s.span_id in evaluated
            and s.span_id in child_parents
            for s in spans
        )

    return delivered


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


@pytest.fixture(scope="module")
def run(settings):
    def ready(records, invocations):
        traced_request_ids = {
            span["meta"].get("request_id")
            for trace in agent_log.all_traces(records)
            for span in trace
            if span["name"] == "aws.lambda"
        }
        if not all(
            inv.request_id in traced_request_ids for inv in invocations.values()
        ):
            return False

        spans = llmobs_events.all_spans(records)
        workflows = {_input_value(s): s for s in spans if s.kind == "workflow"}
        if not all(_prompt(label) in workflows for label in WORKFLOW_LABELS):
            return False
        child_parents = {s.parent_id for s in spans if s.kind == "llm"}
        eval_spans = {
            e["join_on"]["span"]["span_id"]
            for e in llmobs_events.all_evaluations(records)
        }
        return any(_is_bedrock_span(s) for s in spans) and all(
            workflows[_prompt(label)].span_id in child_parents
            and workflows[_prompt(label)].span_id in eval_spans
            for label in WORKFLOW_LABELS
        )

    return run_function(
        settings,
        FUNCTION_KEY,
        EVENTS,
        ready,
        expected_errors={"error"},
        wait_after={label: _delivered(label) for label in EVENTS if label != "error"},
    )


# SDK spans


@pytest.mark.parametrize("label", SDK_LABELS)
def test_workflow_span(run, label):
    span = _workflow_span(run, label)
    assert span.parent_id == "undefined"
    assert span.meta["output"]["value"] == "echo: " + _prompt(label)


@pytest.mark.parametrize("label", SDK_LABELS)
def test_llm_span(run, label):
    workflow = _workflow_span(run, label)
    [llm] = _children(run, workflow)
    assert llm.kind == "llm"
    assert llm.trace_id == workflow.trace_id
    assert llm.meta["model_name"] == MODEL_NAME
    assert llm.meta["model_provider"] == MODEL_PROVIDER
    assert llm.meta["input"]["messages"] == [
        {"role": "user", "content": _prompt(label)}
    ]
    assert llm.meta["output"]["messages"] == [
        {"role": "assistant", "content": "echo: " + _prompt(label)}
    ]
    assert llm.metrics == TOKEN_METRICS


@pytest.mark.parametrize("label", SDK_LABELS)
def test_evaluation_joined_to_span(run, label):
    workflow = _workflow_span(run, label)
    [evaluation] = _evaluations_for(run, workflow)
    assert evaluation["join_on"]["span"]["trace_id"] == workflow.trace_id
    assert evaluation["label"] == EVAL_LABEL
    assert evaluation["metric_type"] == "score"
    assert evaluation["score_value"] == 0.5
    assert evaluation["ml_app"] == ML_APP


@pytest.mark.parametrize("label", WORKFLOW_LABELS)
def test_spans_in_invocation_trace(run, label):
    trace, lambda_span = _lambda_trace(run, label)
    apm_spans = {str(s["span_id"]): s for s in trace}
    workflow = _workflow_span(run, label)
    [llm] = _children(run, workflow)
    # Each LLM Observability span is also an APM span in the invocation's trace,
    # under the aws.lambda span.
    assert workflow.span_id in apm_spans
    assert llm.span_id in apm_spans
    assert apm_spans[workflow.span_id]["parent_id"] == lambda_span["span_id"]


def test_sdk_spans_tagged(run):
    for label in WORKFLOW_LABELS:
        workflow = _workflow_span(run, label)
        for span in [workflow] + _children(run, workflow):
            assert span.ml_app == ML_APP, span
            assert span.tags.get("ml_app") == ML_APP, span.tags
            assert span.tags.get("service") == SERVICE, span.tags


# Bedrock integration


def test_bedrock_llm_span(run):
    span = _bedrock_span(run)
    assert BEDROCK_MODEL in span.meta["model_name"]
    assert span.meta["output"]["messages"][0]["content"] == "echo: " + _prompt(
        "bedrock"
    )
    assert span.metrics == TOKEN_METRICS
    assert span.ml_app == ML_APP


def test_bedrock_span_in_invocation_trace(run):
    trace, lambda_span = _lambda_trace(run, "bedrock")
    apm_spans = {str(s["span_id"]): s for s in trace}
    span = _bedrock_span(run)
    assert span.span_id in apm_spans
    apm_span = apm_spans[span.span_id]
    assert apm_span["resource"] == "InvokeModel"
    assert apm_span["parent_id"] == lambda_span["span_id"]


# Failing LLM call


def test_failed_spans_record_error(run):
    response = run.invocations["error"].response
    assert response["errorMessage"] == FAILURE_MESSAGE
    workflow = _workflow_span(run, "error")
    [llm] = _children(run, workflow)
    for span in (workflow, llm):
        error = span.meta.get("error", {})
        assert error.get("message") == FAILURE_MESSAGE, span
        assert error.get("type", "").endswith("ValueError"), span


def test_flushed_when_handler_raises(run):
    # The failing invocation is the last one, so its evaluation reaches the
    # extension only if the library flushes when the handler raises.
    workflow = _workflow_span(run, "error")
    [evaluation] = _evaluations_for(run, workflow)
    assert evaluation["join_on"]["span"]["trace_id"] == workflow.trace_id
    assert evaluation["label"] == ERROR_EVAL_LABEL
    assert evaluation["categorical_value"] == "failed"


# Transport and logs


def test_sent_through_evp_proxy(run):
    # Agentless mode would send straight to Datadog instead, bypassing the
    # extension.
    evals = llmobs_events.eval_metric_requests(run.records)
    assert evals
    for request in evals:
        assert request.fields["headers"][llmobs_events.EVP_SUBDOMAIN_HEADER] == "api"
    # ddtrace 4.x sends spans on APM traces instead, so span_requests is empty there.
    for request in llmobs_events.span_requests(run.records):
        headers = request.fields["headers"]
        assert headers[llmobs_events.EVP_SUBDOMAIN_HEADER] == "llmobs-intake"


def test_no_unexpected_errors_logged(run):
    # The Lambda runtime logs the failing invocation's error.
    errors = [
        line
        for line in run.log_lines
        if "[ERROR]" in line and FAILURE_MESSAGE not in line
    ]
    assert not errors
