"""Handler for the exception-replay function, checked by the product tests
(products/test_exception_replay.py) rather than by log snapshots.

An invocation with denominator 0 raises ZeroDivisionError out of
compute_ratio and the handler; one with a setting the function doesn't have
raises KeyError out of lookup_setting and the handler. The tests look for these
functions' arguments and locals in the snapshots Exception Replay uploads."""

from datadog_lambda.wrapper import datadog_lambda_wrapper


def compute_ratio(numerator, denominator):
    ratio_label = "integration-ratio"
    return {"label": ratio_label, "value": numerator / denominator}


def lookup_setting(name):
    setting_label = "integration-setting"
    return {"label": setting_label, "value": {"mode": "ratio"}[name]}


@datadog_lambda_wrapper
def handle(event, context):
    request_marker = "marker-" + event["label"]
    if "setting" in event:
        result = lookup_setting(event["setting"])
    else:
        result = compute_ratio(event["numerator"], event["denominator"])
    return {"statusCode": 200, "body": request_marker + " " + str(result)}
