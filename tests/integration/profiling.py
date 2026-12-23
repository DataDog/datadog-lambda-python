"""Handler for the profiling function, checked by the product tests
(products/test_profiling.py) rather than by log snapshots."""

import time

from datadog_lambda.wrapper import datadog_lambda_wrapper


def profiled_cpu_work(seconds):
    """CPU work the tests look for in the profile's samples."""
    cpu_end = time.thread_time() + seconds
    wall_end = time.monotonic() + seconds * 4
    total = 0
    while time.thread_time() < cpu_end and time.monotonic() < wall_end:
        total += sum(i * i for i in range(1000))
    return total


@datadog_lambda_wrapper
def handle(event, context):
    # In Lambda the profiler uploads only after 60 seconds of execution, so
    # one invocation runs for longer than that. Mostly sleeping keeps the
    # profile small (tens of KB): a handler busy for the whole 70 seconds
    # uploads about 2 MB, which takes many log lines to read back.
    # Each burst runs for 0.5s of CPU time (well above ddtrace's adaptive
    # sampling max interval of 100ms) so cpu-time is reliably attributed to
    # profiled_cpu_work rather than landing in time.sleep.
    end = time.monotonic() + event["seconds"]
    while time.monotonic() < end:
        profiled_cpu_work(0.5)
        remaining = end - time.monotonic()
        if remaining > 0:
            time.sleep(min(4.5, remaining))
    return {"statusCode": 200}
