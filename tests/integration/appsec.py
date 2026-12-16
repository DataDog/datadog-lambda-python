"""Handler for the appsec functions, checked by the product tests
(products/test_appsec.py) rather than by log snapshots."""

import json

# datadog_lambda must be imported before ddtrace: datadog_lambda.config sets
# env vars that ddtrace reads when it loads, as in customers' functions.
from datadog_lambda.wrapper import datadog_lambda_wrapper

from ddtrace.appsec.track_user_sdk import track_user


@datadog_lambda_wrapper
def handle(event, context):
    # Lets the tests tell whether a blocked request reached the handler.
    print("APPSEC_HANDLER_RAN " + context.aws_request_id)

    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    if "x-integration-user" in headers:
        # Runs the WAF on the user, and raises a BlockingException from inside
        # the handler if a rule blocks them.
        user = headers["x-integration-user"]
        track_user(user, user_id=user)

    response_headers = {"content-type": "application/json"}
    body = {"message": "hello, dog!"}
    # Echoed into the response: a custom rule matches the header, and API
    # Security extracts the body schema.
    if "x-integration-echo" in headers:
        response_headers["x-integration-echo"] = headers["x-integration-echo"]
        body["echo"] = headers["x-integration-echo"]
    return {
        "statusCode": 200,
        "headers": response_headers,
        "body": json.dumps(body),
    }
