"""Handler for the profiling function, checked by the product tests
(products/test_profiling.py) rather than by log snapshots."""

import time

from datadog_lambda.wrapper import datadog_lambda_wrapper


def profiled_cpu_work(seconds):
    """CPU work the tests look for in the profile's samples."""
    end = time.monotonic() + seconds
    total = 0
    while time.monotonic() < end:
        total += sum(i * i for i in range(1000))
    return total


@datadog_lambda_wrapper
def handle(event, context):
    # In Lambda the profiler uploads only after 60 seconds of execution, so
    # one invocation runs for longer than that. Mostly sleeping keeps the
    # profile small (tens of KB): a handler busy for the whole 70 seconds
    # uploads about 2 MB, which takes many log lines to read back.
    end = time.monotonic() + event["seconds"]
    while time.monotonic() < end:
        profiled_cpu_work(0.05)
        time.sleep(0.95)
    return {"statusCode": 200}
