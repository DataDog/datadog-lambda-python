"""Module of the cold-start-fails function, checked by the product tests
(products/test_cold_start.py) rather than by log snapshots. It fails to load, so
the function never runs."""

import cold_start_modules.broken  # noqa: F401


def handle(event, context):
    return {"statusCode": 200}
