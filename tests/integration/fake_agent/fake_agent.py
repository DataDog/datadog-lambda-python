"""Fake Datadog Agent for the integration tests, run as a Lambda extension.

The fake agent layer installs a launcher at /opt/extensions/datadog-agent, the
path datadog_lambda and ddtrace check to decide whether the Datadog Extension
is present. So the library under test takes the same code path it takes in
production with the extension, but everything it sends stays inside the
execution environment:

  127.0.0.1:8126  trace agent API (traces, and later profiles, LLMObs, ...)
  127.0.0.1:8124  extension API (/lambda/flush)
  127.0.0.1:8125  DogStatsD (UDP)

Every request and datagram is written to stdout, which Lambda sends to the
function's CloudWatch log group. The tests read the records back with
tests/integration/products/agent_log.py.

Standard library only, and it must run on every supported Python (3.8+).
"""

import base64
import json
import os
import socket
import sys
import threading
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXTENSION_NAME = "datadog-agent"
MARKER = "FAKE_AGENT_RECORD"
# base64 characters per log line; CloudWatch truncates events over 256 KB
CHUNK_SIZE = 100000

TRACE_AGENT_PORT = 8126
EXTENSION_API_PORT = 8124
DOGSTATSD_PORT = 8125

REDACTED_HEADERS = ("dd-api-key", "x-dd-api-key", "authorization")
TRACE_PATHS = ("/v0.4/traces", "/v0.5/traces")

# Returned by GET /info, which ddtrace uses to discover what the agent
# supports. Add endpoints here as product tests need them.
INFO = {
    "version": "0.0.0-fake-agent",
    "endpoints": [
        "/v0.4/traces",
        "/v0.5/traces",
        "/profiling/v1/input",
        "/telemetry/proxy/",
        "/evp_proxy/v2/",
        "/v0.1/pipeline_stats",
        "/debugger/v1/input",
        "/debugger/v1/diagnostics",
    ],
    "feature_flags": [],
    "client_drop_p0s": False,
    "span_meta_structs": True,
    "config": {"statsd_port": DOGSTATSD_PORT, "receiver_port": TRACE_AGENT_PORT},
}


class Recorder(object):
    """Writes records to a stream as MARKER lines, splitting large bodies."""

    def __init__(self, out=None, chunk_size=CHUNK_SIZE):
        self._out = out or sys.stdout
        self._chunk_size = chunk_size
        self._lock = threading.Lock()

    def record(self, kind, fields, body=b""):
        body_b64 = base64.b64encode(body).decode("ascii")
        size = self._chunk_size
        chunks = [body_b64[i : i + size] for i in range(0, len(body_b64), size)]
        chunks = chunks or [""]
        record_id = uuid.uuid4().hex
        with self._lock:
            for index, chunk in enumerate(chunks):
                line = dict(fields)
                line.update(
                    id=record_id,
                    kind=kind,
                    chunk=index,
                    chunks=len(chunks),
                    body_b64=chunk,
                )
                self._out.write(MARKER + " " + json.dumps(line, sort_keys=True) + "\n")
            self._out.flush()


def _make_handler(recorder):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _read_body(self):
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                body = b""
                while True:
                    size = int(self.rfile.readline().split(b";")[0].strip(), 16)
                    if size == 0:
                        # Skip trailers up to the blank line.
                        while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                            pass
                        return body
                    body += self.rfile.read(size)
                    self.rfile.readline()
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length else b""

        def _handle(self):
            body = self._read_body()
            path, _, query = self.path.partition("?")
            headers = {
                k.lower(): v
                for k, v in self.headers.items()
                if k.lower() not in REDACTED_HEADERS
            }
            recorder.record(
                "http",
                {
                    "port": self.server.server_address[1],
                    "method": self.command,
                    "path": path,
                    "query": query,
                    "headers": headers,
                },
                body,
            )
            if path.rstrip("/") == "/info":
                payload = INFO
            elif path in TRACE_PATHS:
                payload = {"rate_by_service": {"service:,env:": 1}}
            else:
                payload = {}
            self._respond(200, json.dumps(payload).encode())

        def _respond(self, status, payload):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = do_PUT = _handle

        def log_message(self, format, *args):
            # Keep stdout for records only.
            pass

    return Handler


def serve_http(port, recorder, host="127.0.0.1"):
    server = ThreadingHTTPServer((host, port), _make_handler(recorder))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def serve_dogstatsd(port, recorder, host="127.0.0.1"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))

    def loop():
        while True:
            try:
                data, _ = sock.recvfrom(65535)
            except OSError:
                return
            recorder.record("dogstatsd", {}, data)

    threading.Thread(target=loop, daemon=True).start()
    return sock


def _extensions_api(path, data=None, headers=None):
    url = "http://%s/2020-01-01/extension/%s" % (
        os.environ["AWS_LAMBDA_RUNTIME_API"],
        path,
    )
    request = urllib.request.Request(url, data=data, headers=headers or {})
    return urllib.request.urlopen(request)


def main():
    recorder = Recorder()
    # Listen before registering, so everything is up before the first invocation.
    serve_http(TRACE_AGENT_PORT, recorder)
    serve_http(EXTENSION_API_PORT, recorder)
    serve_dogstatsd(DOGSTATSD_PORT, recorder)

    response = _extensions_api(
        "register",
        data=json.dumps({"events": ["INVOKE", "SHUTDOWN"]}).encode(),
        headers={
            "Lambda-Extension-Name": EXTENSION_NAME,
            "Content-Type": "application/json",
        },
    )
    extension_id = response.headers["Lambda-Extension-Identifier"]
    recorder.record("lifecycle", {"event": "ready"})

    while True:
        event = json.loads(
            _extensions_api(
                "event/next",
                headers={"Lambda-Extension-Identifier": extension_id},
            ).read()
        )
        if event.get("eventType") == "SHUTDOWN":
            recorder.record("lifecycle", {"event": "shutdown"})
            return
        recorder.record(
            "lifecycle", {"event": "invoke", "request_id": event.get("requestId")}
        )


if __name__ == "__main__":
    main()
