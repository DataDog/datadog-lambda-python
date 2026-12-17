"""Offline tests for aws.invoke's retries."""

from __future__ import annotations

import io

import pytest
from botocore.stub import Stubber

import aws

REGION = "eu-west-1"


@pytest.fixture
def lambda_stub(monkeypatch):
    monkeypatch.setattr(aws.time, "sleep", lambda s: None)
    client = aws._client("lambda", REGION, aws._INVOKE_CONFIG)
    with Stubber(client) as stubber:
        yield stubber
        stubber.assert_no_pending_responses()


def _ok():
    return {
        "StatusCode": 200,
        "Payload": io.BytesIO(b'{"statusCode": 200}'),
        "ResponseMetadata": {"RequestId": "req-1"},
    }


def test_invoke_retries_throttling(lambda_stub):
    lambda_stub.add_client_error("invoke", "TooManyRequestsException")
    lambda_stub.add_response("invoke", _ok())
    inv = aws.invoke(REGION, "fn", {})
    assert inv.request_id == "req-1"
    assert inv.response == {"statusCode": 200}


def test_invoke_does_not_retry_other_errors(lambda_stub):
    lambda_stub.add_client_error("invoke", "ServiceException", http_status_code=500)
    with pytest.raises(
        aws._client("lambda", REGION, aws._INVOKE_CONFIG).exceptions.ServiceException
    ):
        aws.invoke(REGION, "fn", {})


def test_invoke_client_has_no_transport_retries():
    config = aws._client("lambda", REGION, aws._INVOKE_CONFIG).meta.config
    assert config.retries["total_max_attempts"] == 1
    assert config.read_timeout > 90  # the profiling function's timeout
