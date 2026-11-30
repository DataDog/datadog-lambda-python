"""Mock Datadog intake, served from a Lambda Function URL.

It accepts every request and writes it to stdout, so the test harness can read
it back from CloudWatch. Nothing needs storage permissions beyond the shared
test role. Bodies are base64 encoded and split into chunks to stay under the
CloudWatch event size limit (256 KB).

Requests must carry the run's random API key, because the Function URL is public.
"""

import base64
import json
import os
import uuid

MARKER = "MOCK_INTAKE_REQUEST"
CHUNK_SIZE = 150_000  # base64 characters per log line


def _header(headers, name):
    name = name.lower()
    for key, value in (headers or {}).items():
        if key.lower() == name:
            return value
    return None


def handle(event, context):
    headers = event.get("headers") or {}
    api_key = _header(headers, "dd-api-key") or _header(headers, "x-dd-api-key")
    path = event.get("rawPath", "")

    # The extension validates its API key at startup.
    if path.rstrip("/").endswith("/api/v1/validate"):
        if api_key != os.environ["MOCK_INTAKE_API_KEY"]:
            return {"statusCode": 403, "body": json.dumps({"valid": False})}
        return {"statusCode": 200, "body": json.dumps({"valid": True})}

    if api_key != os.environ["MOCK_INTAKE_API_KEY"]:
        return {"statusCode": 403, "body": "forbidden"}

    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body_b64 = body
    else:
        body_b64 = base64.b64encode(body.encode("utf-8")).decode("ascii")

    request_id = str(uuid.uuid4())
    chunks = [
        body_b64[i : i + CHUNK_SIZE] for i in range(0, len(body_b64), CHUNK_SIZE)
    ] or [""]
    recorded_headers = {
        k.lower(): v
        for k, v in headers.items()
        if k.lower() not in ("dd-api-key", "x-dd-api-key", "authorization")
    }
    for index, chunk in enumerate(chunks):
        print(
            MARKER
            + " "
            + json.dumps(
                {
                    "id": request_id,
                    "method": event.get("requestContext", {})
                    .get("http", {})
                    .get("method"),
                    "path": path,
                    "query": event.get("rawQueryString", ""),
                    "headers": recorded_headers,
                    "chunk": index,
                    "chunks": len(chunks),
                    "body_b64": chunk,
                }
            )
        )
    return {"statusCode": 202, "body": "{}"}
