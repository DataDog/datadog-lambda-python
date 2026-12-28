"""Handler for the cold-start-idle function, checked by the product tests
(products/test_cold_start.py) rather than by log snapshots.

Sleeps after its imports, so the first invocation starts more than 10 seconds
after the library loaded, as when Lambda initializes a sandbox ahead of the
first request. Wrapped with the decorator rather than
datadog_lambda.handler.handler so this module itself—and its sleep—isn't traced
as an import."""

import sys
import time

from datadog_lambda.wrapper import datadog_lambda_wrapper

import cold_start_modules.child  # noqa: F401

time.sleep(11)


@datadog_lambda_wrapper
def handle(event, context):
    return {"imported": [m for m in event["modules"] if m in sys.modules]}
