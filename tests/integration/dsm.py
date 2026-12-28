"""Handler for the dsm function, checked by the product tests
(products/test_dsm.py) rather than by log snapshots.

The library sets the consume checkpoints before the handler runs, from the
trigger's event. The tests add these keys to an event to make the handler do
more:
- "produce_to": send an SQS message to this queue URL, and return the
  "_datadog" attribute ddtrace injected into it, and the times (in ms) just
  before and after the call. A botocore Stubber answers the call, inside the
  instrumented call.
- "wait_s": keep running this many seconds, for ddtrace's background thread to
  send the checkpoints.
- "fail": raise an error, after waiting.
"""

import json
import os
import time

# Send checkpoints every second instead of every 10, so that each test
# invocation can outlast the interval. Set here, before ddtrace loads, because
# Lambda rejects configured variables whose names start with an underscore.
os.environ["_DD_TRACE_STATS_WRITER_INTERVAL"] = "1"

# datadog_lambda must be imported before ddtrace: datadog_lambda.config sets
# env vars that ddtrace reads when it loads, as in customers' functions.
from datadog_lambda.wrapper import datadog_lambda_wrapper

import boto3
from botocore.stub import Stubber

FAILURE_MESSAGE = "integration-dsm-failure"


def send_message(queue_url):
    client = boto3.client("sqs")
    sent = {}
    # Runs inside ddtrace's instrumentation, so it sees what ddtrace injected.
    client.meta.events.register(
        "provide-client-params.sqs.SendMessage",
        lambda params, **kwargs: sent.update(params),
    )
    with Stubber(client) as stubber:
        stubber.add_response("send_message", {"MessageId": "stubbed"})
        before_ms = int(time.time() * 1000)
        client.send_message(QueueUrl=queue_url, MessageBody="integration")
        after_ms = int(time.time() * 1000)
    return {
        "injected": json.loads(sent["MessageAttributes"]["_datadog"]["StringValue"]),
        "sent_between_ms": [before_ms, after_ms],
    }


@datadog_lambda_wrapper
def handle(event, context):
    produced = {}
    if "produce_to" in event:
        produced = send_message(event["produce_to"])
    time.sleep(event.get("wait_s", 0))
    if event.get("fail"):
        raise ValueError(FAILURE_MESSAGE)
    return dict(produced, statusCode=200)
