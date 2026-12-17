"""Fake Datadog Agent for the integration tests, run as a Lambda extension.

The fake agent layer installs a launcher at /opt/extensions/datadog-agent, the
path datadog_lambda and ddtrace check to decide whether the Datadog Extension
is present. So the library under test takes the same code path it takes in
production with the extension, but what it sends to the trace agent API
(127.0.0.1:8126) and DogStatsD (UDP 127.0.0.1:8125) stays inside the
execution environment.

Every request and datagram is written to stdout, which Lambda sends to the
function's CloudWatch log group. The tests read the records back with
tests/integration/products/agent_log.py.

DogStatsD datagrams are read only at points where the fake agent is known to
be running: before it handles each HTTP request, and after each Extensions
API event. The library sends custom metrics during the handler and the trace
at the end of the invocation, so the trace request picks up that invocation's
datagrams. A background reader could instead be frozen by Lambda between
reading a datagram and printing it.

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
# base64 characters per log line; CloudWatch truncates log events over 256 KB
CHUNK_SIZE = 100000
TRACE_AGENT_PORT = 8126
DOGSTATSD_PORT = 8125
REDACTED_HEADERS = ("dd-api-key", "x-dd-api-key", "authorization")
TRACE_PATHS = ("/v0.4/traces", "/v0.5/traces")

# Returned by GET /info, which ddtrace uses to discover what the agent supports.
# The endpoints the Datadog Extension advertises (bottlecap's trace_agent.rs),
# so the library picks the same transports as in production: LLM Observability,
# for example, sends through the EVP proxy only if /info lists it.
INFO = {
    "version": "0.0.0-fake-agent",
    "endpoints": list(TRACE_PATHS)
    + [
        "/v0.6/stats",
        "/v0.1/pipeline_stats",
        "/profiling/v1/input",
        "/info",
        "/evp_proxy/v2/api/intake/llm-obs/v1/eval-metric",
        "/evp_proxy/v2/api/intake/llm-obs/v2/eval-metric",
        "/evp_proxy/v2/api/v2/llmobs",
        "/evp_proxy/v2/",
        "/evp_proxy/v2/api/v2/flagevaluation",
        "/evp_proxy/v2/api/v2/exposures",
        "/debugger/v1/input",
        "/debugger/v2/input",
        "/debugger/v1/diagnostics",
    ],
    "client_drop_p0s": False,
}


class Recorder(object):
    """Writes records to a stream as MARKER lines, splitting large bodies
    across lines."""

    def __init__(self, out=None, chunk_size=CHUNK_SIZE):
        self._out = out or sys.stdout
        self._chunk_size = chunk_size
        self._lock = threading.Lock()

    def record(self, kind, fields, body=b""):
        body_b64 = base64.b64encode(body).decode()
        size = self._chunk_size
        chunks = [body_b64[i : i + size] for i in range(0, len(body_b64), size)]
        chunks = chunks or [""]
        record_id = uuid.uuid4().hex
        with self._lock:
            for index, chunk in enumerate(chunks):
                line = dict(
                    fields,
                    kind=kind,
                    id=record_id,
                    chunk=index,
                    chunks=len(chunks),
                    body_b64=chunk,
                )
                self._out.write(MARKER + " " + json.dumps(line, sort_keys=True) + "\n")
            self._out.flush()


def _make_handler(recorder, before_request):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _read_body(self):
            """The request body, and whether it was cut off (the client closed
            the connection before sending all of it)."""
            if "chunked" not in self.headers.get("Transfer-Encoding", "").lower():
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                return body, len(body) < length
            # ddtrace 3.x uploads profiles with chunked encoding.
            chunks = []
            while True:
                size_line = self.rfile.readline()
                try:
                    size = int(size_line.split(b";")[0].strip(), 16)
                except ValueError:
                    return b"".join(chunks), True
                if not size:
                    # Optional trailer lines, then an empty line
                    while self.rfile.readline().strip():
                        pass
                    return b"".join(chunks), False
                chunk = self.rfile.read(size)
                chunks.append(chunk)
                if len(chunk) < size:
                    return b"".join(chunks), True
                self.rfile.readline()  # CRLF after the chunk data

        def _handle(self):
            before_request()
            body, truncated = self._read_body()
            path = self.path.partition("?")[0]
            headers = {
                k.lower(): v
                for k, v in self.headers.items()
                if k.lower() not in REDACTED_HEADERS
            }
            fields = {"method": self.command, "path": path, "headers": headers}
            if truncated:
                fields["truncated"] = True
            recorder.record("http", fields, body)
            if truncated:
                # The client is gone; nothing to respond to.
                self.close_connection = True
                return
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


def serve_http(port, recorder, host="127.0.0.1", before_request=lambda: None):
    server = ThreadingHTTPServer((host, port), _make_handler(recorder, before_request))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class DogStatsD(object):
    """Queues DogStatsD datagrams in the socket until drain() records them."""

    def __init__(self, port, recorder, host="127.0.0.1"):
        self._recorder = recorder
        self._lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Room for the datagrams sent between two drains.
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.sock.bind((host, port))
        self.sock.setblocking(False)

    def drain(self):
        with self._lock:
            while True:
                try:
                    data = self.sock.recv(65535)
                except (BlockingIOError, InterruptedError):
                    return
                self._recorder.record("dogstatsd", {}, data)


def _extensions_api(path, data=None, headers=None):
    url = "http://%s/2020-01-01/extension/%s" % (
        os.environ["AWS_LAMBDA_RUNTIME_API"],
        path,
    )
    return urllib.request.urlopen(urllib.request.Request(url, data, headers or {}))


def main():
    recorder = Recorder()
    # Listen before registering, so everything is up before the first invocation.
    dogstatsd = DogStatsD(DOGSTATSD_PORT, recorder)
    serve_http(TRACE_AGENT_PORT, recorder, before_request=dogstatsd.drain)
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
            event_type = json.loads(next_event.read()).get("eventType")
        # Datagrams from a previous invocation that sent no trace afterwards
        dogstatsd.drain()
        if event_type == "SHUTDOWN":
            return


if __name__ == "__main__":
    main()
