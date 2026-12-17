"""Invoke the deployed test functions and read their logs back."""

from __future__ import annotations

import functools
import json
import time
from dataclasses import dataclass
from typing import Any, Callable, List, Optional

import boto3
from botocore.config import Config

# Lambda and CloudWatch Logs limits are shared by every pipeline using the
# account, so back off and retry throttled calls.
_BOTO_CONFIG = Config(retries={"mode": "standard", "max_attempts": 10})
# Invoke is not idempotent: botocore would retry a connection error or read
# timeout as a second invocation. So invoke() retries only throttling, which
# Lambda rejects before running the function. Invocations run for up to 90
# seconds (the profiling function's timeout), so wait longer than that.
_INVOKE_CONFIG = Config(retries={"total_max_attempts": 1}, read_timeout=120)
_INVOKE_ATTEMPTS = 10


@functools.lru_cache(maxsize=None)
def _client(service: str, region: str, config: Config = _BOTO_CONFIG):
    return boto3.client(service, region_name=region, config=config)


@dataclass
class Invocation:
    request_id: str
    response: Any
    function_error: Optional[str]


def invoke(region: str, function_name: str, event: Any) -> Invocation:
    client = _client("lambda", region, _INVOKE_CONFIG)
    for attempt in range(_INVOKE_ATTEMPTS):
        try:
            result = client.invoke(
                FunctionName=function_name,
                Payload=json.dumps(event).encode(),
            )
            break
        except client.exceptions.TooManyRequestsException:
            if attempt == _INVOKE_ATTEMPTS - 1:
                raise
            time.sleep(min(2**attempt, 20))
    payload = result["Payload"].read()
    try:
        response = json.loads(payload)
    except ValueError:
        response = payload.decode("utf-8", "replace")
    return Invocation(
        # The invoke request ID is the invocation's aws_request_id.
        request_id=result["ResponseMetadata"]["RequestId"],
        response=response,
        function_error=result.get("FunctionError"),
    )


def read_log_lines(
    region: str, function_name: str, start_ms: Optional[int] = None
) -> List[str]:
    """Every log line the function wrote (optionally since start_ms), oldest first."""
    client = _client("logs", region)
    events = []
    kwargs = {"logGroupName": "/aws/lambda/" + function_name}
    if start_ms is not None:
        kwargs["startTime"] = start_ms
    try:
        for page in client.get_paginator("filter_log_events").paginate(**kwargs):
            events.extend(page["events"])
    except client.exceptions.ResourceNotFoundException:
        # The log group appears with the first log line.
        return []
    events.sort(key=lambda e: (e["timestamp"], e.get("ingestionTime", 0)))
    return [e["message"] for e in events]


def poll(
    check: Callable[[], Any], timeout_s: float, interval_s: float = 5
) -> Optional[Any]:
    """Call check until it returns something truthy, or None after timeout_s."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = check()
        if result:
            return result
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)
