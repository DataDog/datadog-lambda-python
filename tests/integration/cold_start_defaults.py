"""Handler for the cold-start-defaults function, checked by the product tests
(products/test_cold_start.py) rather than by log snapshots. Wrapped with the
decorator, and always raises."""

from datadog_lambda.wrapper import datadog_lambda_wrapper

import cold_start_modules.child  # noqa: F401
import cold_start_modules.quick  # noqa: F401


@datadog_lambda_wrapper
def handle(event, context):
    raise RuntimeError("integration-cold-start-failure")
