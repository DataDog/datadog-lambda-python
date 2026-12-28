"""Handler for the ffe function, checked by the product tests
(products/test_ffe.py) rather than by log snapshots.

The Datadog OpenFeature provider is set when the module loads, as in customers'
functions, and waits for the flags. The event picks what the invocation does:
- "evaluations": flags to evaluate, each {"flag", "type", "default", "subject",
  "attributes"}. The result of each is returned in the same order.
- "wait_s": keep running this many seconds, for ddtrace's background threads to
  send the exposures and evaluation counts.
- "fail": raise an error, after waiting.
"""

import time
import uuid

# datadog_lambda must be imported before ddtrace: datadog_lambda.config sets
# env vars that ddtrace reads when it loads, as in customers' functions.
from datadog_lambda.wrapper import datadog_lambda_wrapper

from ddtrace.openfeature import DataDogProvider
from openfeature import api
from openfeature.evaluation_context import EvaluationContext

FAILURE_MESSAGE = "integration-ffe-failure"
# Returned by each invocation, to show which ones ran in the same sandbox
SANDBOX_ID = uuid.uuid4().hex

# Raises if no flags arrive in time.
api.set_provider_and_wait(DataDogProvider())
client = api.get_client()


def evaluate(evaluation):
    get_details = getattr(client, "get_%s_details" % evaluation["type"])
    details = get_details(
        evaluation["flag"],
        evaluation["default"],
        EvaluationContext(evaluation["subject"], evaluation["attributes"]),
    )
    return {
        "value": details.value,
        "variant": details.variant,
        "reason": details.reason,
        "error_code": details.error_code,
    }


@datadog_lambda_wrapper
def handle(event, context):
    results = [evaluate(evaluation) for evaluation in event["evaluations"]]
    time.sleep(event["wait_s"])
    if event.get("fail"):
        raise ValueError(FAILURE_MESSAGE)
    return {"statusCode": 200, "results": results, "sandbox_id": SANDBOX_ID}
