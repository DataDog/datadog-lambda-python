"""Smoke test for the mock intake: the extension sends traces and metrics to it.

Decoding payloads (protobuf traces, series, sketches) is left to the feature
tests that need it. Here we check that the right endpoints were hit and that
the payloads come from this run's function.
"""

from __future__ import annotations

import pytest

from .conftest import load_event
from .harness import aws

pytestmark = pytest.mark.extension

TRACE_PATH_FRAGMENT = "/api/v0.2/traces"
METRIC_PATH_FRAGMENTS = (
    "/api/v2/series",
    "/api/v1/series",
    "/api/beta/sketches",
    "/api/v1/distribution_points",
)


def _hit(requests, fragments):
    return [r for r in requests if any(f in r.normalized_path for f in fragments)]


@pytest.fixture(scope="module")
def intake_requests(run_settings, stack, extension_function):
    inv = aws.invoke(
        run_settings.region, extension_function, load_event("api-gateway-get")
    )
    assert inv.function_error is None, inv.response
    aws.wait_for_logs(run_settings.region, extension_function, [inv.request_id])

    def done(requests):
        return bool(_hit(requests, [TRACE_PATH_FRAGMENT])) and bool(
            _hit(requests, METRIC_PATH_FRAGMENTS)
        )

    try:
        return aws.wait_for_intake(run_settings.region, extension_function, done)
    except TimeoutError:
        # Show what did arrive, and what the extension logged about it.
        seen = aws.wait_for_intake(
            run_settings.region, extension_function, lambda r: True, timeout_s=0
        )
        problems = [
            line.rstrip()
            for line in aws.read_log_lines(run_settings.region, extension_function)
            if "DD_EXTENSION" in line and ("ERROR" in line or "WARN" in line)
        ]
        pytest.fail(
            "mock intake never got traces and metrics; saw paths %r\n"
            "extension warnings/errors (last 30):\n%s"
            % (sorted({r.normalized_path for r in seen}), "\n".join(problems[-30:]))
        )


def test_traces_reach_mock_intake(intake_requests, extension_function):
    traces = _hit(intake_requests, [TRACE_PATH_FRAGMENT])
    assert traces
    # Protobuf keeps strings as raw bytes, so the function name shows up in the body.
    assert any(extension_function.lower().encode() in r.body for r in traces)
    assert any(b"aws.lambda" in r.body for r in traces)


def test_metrics_reach_mock_intake(intake_requests):
    metrics = _hit(intake_requests, METRIC_PATH_FRAGMENTS)
    assert metrics
    assert any(
        b"aws.lambda.enhanced.invocations" in r.body or b"hello.dog" in r.body
        for r in metrics
    )
