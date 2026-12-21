"""Handler for the llmobs function, checked by the product tests
(products/test_llmobs.py) rather than by log snapshots.

The event's "mode" picks what the invocation does:
- "sdk": a workflow around an LLM call, both traced with the LLM Observability
  SDK, and an evaluation of the workflow.
- "bedrock": a Bedrock InvokeModel call, traced by ddtrace's Bedrock
  integration. A botocore Stubber answers it, inside the instrumented call.
- "error": like "sdk", but the LLM call raises. The workflow submits an
  evaluation, then the error propagates out of the handler.
"""

import io
import json

# datadog_lambda must be imported before ddtrace: datadog_lambda.config sets
# env vars that ddtrace reads when it loads, as in customers' functions.
from datadog_lambda.wrapper import datadog_lambda_wrapper

import boto3
from botocore.response import StreamingBody
from botocore.stub import Stubber
from ddtrace.llmobs import LLMObs
from ddtrace.llmobs.decorators import llm, workflow

MODEL_NAME = "integration-model"
MODEL_PROVIDER = "integration-provider"
BEDROCK_MODEL_ID = "amazon.titan-text-express-v1"
FAILURE_MESSAGE = "integration-llm-failure"


@llm(model_name=MODEL_NAME, model_provider=MODEL_PROVIDER)
def call_model(prompt, fail):
    # Stands in for a call to an LLM provider.
    if fail:
        raise ValueError(FAILURE_MESSAGE)
    completion = "echo: " + prompt
    LLMObs.annotate(
        input_data=[{"role": "user", "content": prompt}],
        output_data=[{"role": "assistant", "content": completion}],
        metrics={"input_tokens": 3, "output_tokens": 5, "total_tokens": 8},
    )
    return completion


@workflow
def answer(prompt, fail=False):
    LLMObs.annotate(input_data=prompt)
    try:
        completion = call_model(prompt, fail)
    except ValueError:
        LLMObs.submit_evaluation(
            label="integration-error",
            metric_type="categorical",
            value="failed",
            span=LLMObs.export_span(),
        )
        raise
    LLMObs.annotate(output_data=completion)
    LLMObs.submit_evaluation(
        label="integration-score",
        metric_type="score",
        value=0.5,
        span=LLMObs.export_span(),
    )
    return completion


def invoke_bedrock(prompt):
    client = boto3.client("bedrock-runtime")
    body = json.dumps(
        {
            "inputTextTokenCount": 3,
            "results": [
                {
                    "tokenCount": 5,
                    "outputText": "echo: " + prompt,
                    "completionReason": "FINISH",
                }
            ],
        }
    ).encode()
    response = {
        "body": StreamingBody(io.BytesIO(body), len(body)),
        "contentType": "application/json",
        # Bedrock reports token counts in these headers.
        "ResponseMetadata": {
            "RequestId": "stubbed",
            "HTTPStatusCode": 200,
            "HTTPHeaders": {
                "x-amzn-bedrock-input-token-count": "3",
                "x-amzn-bedrock-output-token-count": "5",
                "x-amzn-bedrock-invocation-latency": "10",
            },
            "RetryAttempts": 0,
        },
    }
    with Stubber(client) as stubber:
        stubber.add_response("invoke_model", response)
        result = client.invoke_model(
            modelId=BEDROCK_MODEL_ID,
            body=json.dumps(
                {"inputText": prompt, "textGenerationConfig": {"maxTokenCount": 50}}
            ),
        )
    return json.loads(result["body"].read())["results"][0]["outputText"]


@datadog_lambda_wrapper
def handle(event, context):
    mode = event["mode"]
    if mode == "bedrock":
        completion = invoke_bedrock(event["prompt"])
    elif mode in ("sdk", "error"):
        completion = answer(event["prompt"], fail=mode == "error")
    else:
        raise ValueError("unknown mode: %r" % (mode,))
    return {"statusCode": 200, "body": completion}
