"""Fake Datadog Agent for the integration tests, run as a Lambda extension.

The fake agent layer installs a launcher at /opt/extensions/datadog-agent, the
path datadog_lambda and ddtrace check to decide whether the Datadog Extension
is present. So the library under test takes the same code path it takes in
production with the extension, but what it sends to the trace agent API
(127.0.0.1:8126) and DogStatsD (UDP 127.0.0.1:8125) stays inside the
execution environment.

Every request and datagram is written to stdout, which Lambda sends to the function's
CloudWatch log group. The tests read the records back with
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXTENSION_NAME = "datadog-agent"
MARKER = "FAKE_AGENT_RECORD"
TRACE_AGENT_PORT = 8126
DOGSTATSD_PORT = 8125
REDACTED_HEADERS = ("dd-api-key", "x-dd-api-key", "authorization")
TRACE_PATHS = ("/v0.4/traces", "/v0.5/traces")

# Returned by GET /info, which ddtrace uses to discover what the agent supports.
INFO = {"version": "0.0.0-fake-agent", "endpoints": list(TRACE_PATHS)}


class Recorder(object):
    """Writes one MARKER line per record to a stream."""

    def __init__(self, out=None):
        self._out = out or sys.stdout
        self._lock = threading.Lock()

    def record(self, kind, fields, body=b""):
        line = dict(fields, kind=kind, body_b64=base64.b64encode(body).decode())
        with self._lock:
            self._out.write(MARKER + " " + json.dumps(line, sort_keys=True) + "\n")
            self._out.flush()


def _make_handler(recorder):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            path = self.path.partition("?")[0]
            headers = {
                k.lower(): v
                for k, v in self.headers.items()
                if k.lower() not in REDACTED_HEADERS
            }
            recorder.record(
                "http",
                {"method": self.command, "path": path, "headers": headers},
                body,
            )
            if path.rstrip("/") == "/info":
                payload = INFO
            elif path in TRACE_PATHS:
                payload = {"rate_by_service": {"service:,env:": 1}}
            else:
                payload = {}
            payload = json.dumps(payload).encode()
            self.send_response(200)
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
                data = sock.recv(65535)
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
    return urllib.request.urlopen(urllib.request.Request(url, data, headers or {}))


def main():
    recorder = Recorder()
    # Listen before registering, so everything is up before the first invocation.
    serve_http(TRACE_AGENT_PORT, recorder)
    serve_dogstatsd(DOGSTATSD_PORT, recorder)
    with _extensions_api(
        "register",
        data=json.dumps({"events": ["INVOKE", "SHUTDOWN"]}).encode(),
        headers={"Lambda-Extension-Name": EXTENSION_NAME},
    ) as response:
        extension_id = response.headers["Lambda-Extension-Identifier"]
    recorder.record("lifecycle", {"event": "ready"})

    while True:
        with _extensions_api(
            "event/next", headers={"Lambda-Extension-Identifier": extension_id}
        ) as next_event:
            if json.loads(next_event.read()).get("eventType") == "SHUTDOWN":
                return


if __name__ == "__main__":
    main()
