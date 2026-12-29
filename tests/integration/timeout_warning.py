"""Handler for the timeout and timeout-deadline functions, checked by the product
tests (products/test_timeout.py) rather than by log snapshots.

The event's scenario says how the invocation spends its time. Most run until
Lambda stops them at the function's timeout.

handle is wrapped with the decorator. The timeout function uses handle_unwrapped
instead, through datadog_lambda.handler.handler: ddtrace, which sends the traces of
invocations about to time out, patches the function differently in each case."""

import asyncio
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from datadog_lambda.metric import lambda_metric
from datadog_lambda.wrapper import datadog_lambda_wrapper
from ddtrace.trace import tracer

SANDBOX_ID = str(uuid.uuid4())
# Longer than the functions' timeout
FOREVER_S = 60


def nested():
    with tracer.trace("integration.finished"):
        pass
    with tracer.trace("integration.outer"):
        with tracer.trace("integration.inner"):
            time.sleep(FOREVER_S)


def in_asyncio_tasks():
    async def work():
        with tracer.trace("integration.task"):
            await asyncio.sleep(FOREVER_S)

    async def main():
        await asyncio.gather(work(), work())

    asyncio.run(main())


def in_thread():
    def work():
        with tracer.trace("integration.thread"):
            time.sleep(FOREVER_S)

    # ddtrace continues the trace in the executor's threads.
    with ThreadPoolExecutor(max_workers=1) as executor:
        executor.submit(work).result()


SCENARIOS = {
    "nested": nested,
    "asyncio": in_asyncio_tasks,
    "thread": in_thread,
}


def handle_unwrapped(event, context):
    remaining_ms = context.get_remaining_time_in_millis()
    # When Lambda will stop the invocation, to compare the spans' end with
    tracer.current_span().set_tag(
        "integration.timeout_at_ns", str(time.time_ns() + remaining_ms * 1_000_000)
    )
    lambda_metric(
        "integration.timeout.started",
        1,
        tags=["request_id:" + context.aws_request_id],
    )
    scenario = event["scenario"]
    if scenario in SCENARIOS:
        SCENARIOS[scenario]()
    elif scenario == "late":
        # Return shortly before the timeout
        left_ms = context.get_remaining_time_in_millis() - event["return_with_ms_left"]
        time.sleep(max(left_ms, 0) / 1000)
    elif scenario != "fast":
        raise ValueError(scenario)
    return {"statusCode": 200, "sandbox_id": SANDBOX_ID}


handle = datadog_lambda_wrapper(handle_unwrapped)
