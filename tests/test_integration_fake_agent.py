"""Offline tests for the product integration test harness: the fake agent
(tests/integration/fake_agent) and the code that reads its records back
(tests/integration/products/agent_log.py)."""

import gzip
import http.client
import importlib.util
import io
import json
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

INTEGRATION_DIR = Path(__file__).resolve().parent / "integration"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    # dataclasses look their module up in sys.modules
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fake_agent = _load(
    "integration_fake_agent", INTEGRATION_DIR / "fake_agent" / "fake_agent.py"
)
agent_log = _load(
    "integration_agent_log", INTEGRATION_DIR / "products" / "agent_log.py"
)


class ThreadSafeStream(io.StringIO):
    """StringIO the fake agent writes to from its server threads."""

    def __init__(self):
        super().__init__()
        self._lock = threading.Lock()

    def write(self, text):
        with self._lock:
            return super().write(text)

    def lines(self):
        with self._lock:
            return self.getvalue().splitlines()


def _records(stream):
    return agent_log.parse_records(stream.lines())


def _wait_for_records(stream, count, timeout_s=5):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        records = _records(stream)
        if len(records) >= count:
            return records
        time.sleep(0.01)
    raise AssertionError("expected %d records, got %r" % (count, stream.lines()))


@pytest.fixture
def stream():
    return ThreadSafeStream()


@pytest.fixture
def http_port(stream):
    server = fake_agent.serve_http(0, fake_agent.Recorder(out=stream))
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _request(port, method, path, body=None, headers=None, encode_chunked=False):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(
            method,
            path,
            body=body,
            headers=headers or {},
            encode_chunked=encode_chunked,
        )
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def test_large_body_is_chunked_and_reassembled():
    stream = ThreadSafeStream()
    body = bytes(range(256)) * 40
    fake_agent.Recorder(out=stream, chunk_size=1000).record(
        "http", {"path": "/x"}, body
    )

    lines = stream.lines()
    assert len(lines) > 1
    # Interleaved unrelated log lines are ignored.
    lines.insert(1, "START RequestId: abc")
    (record,) = agent_log.parse_records(lines)
    assert record.kind == "http"
    assert record.path == "/x"
    assert record.raw_body == body


def test_incomplete_record_is_dropped():
    stream = ThreadSafeStream()
    fake_agent.Recorder(out=stream, chunk_size=10).record("http", {}, b"x" * 100)
    lines = stream.lines()
    assert agent_log.parse_records(lines[:-1]) == []
    assert len(agent_log.parse_records(lines)) == 1


def test_records_keep_their_order():
    stream = ThreadSafeStream()
    recorder = fake_agent.Recorder(out=stream)
    for event in ("ready", "invoke", "shutdown"):
        recorder.record("lifecycle", {"event": event})
    assert [r.fields["event"] for r in _records(stream)] == [
        "ready",
        "invoke",
        "shutdown",
    ]


def test_traces_request_is_recorded(stream, http_port):
    body = b"\x91\x90"  # msgpack: one empty trace
    status, payload = _request(
        http_port,
        "PUT",
        "/v0.4/traces?foo=bar",
        body=gzip.compress(body),
        headers={
            "Content-Encoding": "gzip",
            "DD-API-KEY": "secret",
            "Datadog-Meta-Lang": "python",
        },
    )
    assert status == 200
    assert "rate_by_service" in payload

    (record,) = _wait_for_records(stream, 1)
    assert record.kind == "http"
    assert record.port == http_port
    assert record.fields["method"] == "PUT"
    assert record.path == "/v0.4/traces"
    assert record.fields["query"] == "foo=bar"
    assert record.headers["datadog-meta-lang"] == "python"
    assert "dd-api-key" not in record.headers
    assert record.body == body


def test_chunked_request_body(stream, http_port):
    status, _ = _request(
        http_port,
        "POST",
        "/profiling/v1/input",
        body=iter([b"hello ", b"chunked ", b"world"]),
        encode_chunked=True,
    )
    assert status == 200
    (record,) = _wait_for_records(stream, 1)
    assert record.body == b"hello chunked world"


def test_info_lists_trace_endpoints(http_port):
    status, payload = _request(http_port, "GET", "/info")
    assert status == 200
    assert "/v0.4/traces" in payload["endpoints"]
    assert "/v0.5/traces" in payload["endpoints"]


def test_dogstatsd_datagrams(stream):
    sock = fake_agent.serve_dogstatsd(0, fake_agent.Recorder(out=stream))
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.sendto(
            b"hello.dog:1|d|#team:serverless,role:hello\ncount:21|c|@0.5|T1700000000",
            sock.getsockname(),
        )
        client.close()
        (record,) = _wait_for_records(stream, 1)
    finally:
        sock.close()

    hello, count = agent_log.decode_dogstatsd(record)
    assert (hello.name, hello.value, hello.type) == ("hello.dog", 1, "d")
    assert hello.tags == ["team:serverless", "role:hello"]
    assert (count.name, count.value, count.type, count.tags) == ("count", 21, "c", [])


def test_decompress():
    assert agent_log.decompress(gzip.compress(b"abc"), "gzip") == b"abc"
    assert agent_log.decompress(b"abc", "") == b"abc"
    import zlib

    assert agent_log.decompress(zlib.compress(b"abc"), "deflate") == b"abc"
    with pytest.raises(ValueError):
        agent_log.decompress(b"abc", "br")


SPAN = {
    "service": "svc",
    "name": "aws.lambda",
    "resource": "res",
    "trace_id": 1,
    "span_id": 2,
    "parent_id": 0,
    "start": 3,
    "duration": 4,
    "error": 0,
    "meta": {"request_id": "abc"},
    "metrics": {"_sampling_priority_v1": 1},
    "type": "serverless",
}


def _trace_record(path, payload):
    return agent_log.Record(
        id="1", kind="http", fields={"path": path}, raw_body=payload
    )


def test_decode_v04_traces():
    msgpack = pytest.importorskip("msgpack")
    record = _trace_record("/v0.4/traces", msgpack.packb([[SPAN]]))
    assert agent_log.decode_traces(record) == [[SPAN]]
    assert agent_log.all_traces([record]) == [[SPAN]]


def test_decode_v05_traces():
    msgpack = pytest.importorskip("msgpack")
    strings = ["", "svc", "aws.lambda", "res", "request_id", "abc"]
    strings += ["_sampling_priority_v1", "serverless"]
    span = [1, 2, 3, 1, 2, 0, 3, 4, 0, {4: 5}, {6: 1}, 7]
    record = _trace_record("/v0.5/traces", msgpack.packb([strings, [[span]]]))
    assert agent_log.decode_traces(record) == [[SPAN]]
