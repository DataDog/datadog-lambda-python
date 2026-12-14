"""Handler for the extension-baseline function, checked by the product tests
(products/test_extension_baseline.py) rather than by log snapshots."""

import requests

from datadog_lambda.metric import lambda_metric
from datadog_lambda.wrapper import datadog_lambda_wrapper


@datadog_lambda_wrapper
def handle(event, context):
    # Sent after the test invocations (products/conftest.py). Return before
    # emitting metrics, so it doesn't add to what the tests count.
    if event.get("fake_agent_drain"):
        return {"statusCode": 200}

    # DogStatsD points carry no request ID, so tag them with it to let the
    # tests match each point to its invocation.
    request_tag = "request_id:" + context.aws_request_id
    lambda_metric("hello.dog", 1, tags=["team:serverless", "role:hello", request_tag])
    lambda_metric(
        "tests.integration.count",
        21,
        tags=["test:integration", "role:hello", request_tag],
    )

    # Traced as a child of the aws.lambda span
    requests.get("https://datadoghq.com")

    return {"statusCode": 200}
