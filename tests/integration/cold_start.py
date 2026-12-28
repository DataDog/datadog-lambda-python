"""Handler for the cold-start function, checked by the product tests
(products/test_cold_start.py) rather than by log snapshots.

Not wrapped here: the function's handler is datadog_lambda.handler.handler, as
the Datadog installation tools configure it, which imports this module and wraps
handle. Each invocation imports the module the event names, inside a client
span, and returns an ID that tells which sandbox it ran in."""

import uuid
from importlib import import_module

from ddtrace.trace import tracer

import cold_start_modules.parent  # noqa: F401

try:
    import cold_start_modules.broken  # noqa: F401
except ValueError:
    pass  # as with an optional dependency

SANDBOX_ID = str(uuid.uuid4())


def handle(event, context):
    with tracer.trace("integration.client", service="integration-client") as span:
        span.set_tag("span.kind", "client")
        import_module(event["lazy_import"])
    return {"statusCode": 200, "sandbox_id": SANDBOX_ID}
