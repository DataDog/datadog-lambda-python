"""Offline tests for the fake agent (tests/integration/fake_agent) and the code
that reads its records back (tests/integration/products/agent_log.py)."""

import http.client
import importlib.util
import io
import json
import socket
import sys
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


@pytest.fixture
def agent():
    """A running fake agent HTTP server and the stream it records to."""
    out = io.StringIO()
    server = fake_agent.serve_http(0, fake_agent.Recorder(out=out))
    yield server.server_address[1], out
    server.shutdown()
    server.server_close()


def _request(port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def test_trace_request_is_recorded(agent):
    port, out = agent
    status, payload = _request(
        port,
        "PUT",
        "/v0.5/traces?foo=bar",
        body=b"\x92\x90\x90",
        headers={"DD-API-KEY": "secret", "Datadog-Meta-Lang": "python"},
    )
    assert status == 200
    assert "rate_by_service" in payload

    # Unrelated log lines are ignored.
    lines = ["START RequestId: abc"] + out.getvalue().splitlines()
    (record,) = agent_log.parse_records(lines)
    assert record.is_trace_request
    assert record.fields["method"] == "PUT"
    assert record.path == "/v0.5/traces"
    assert record.fields["headers"]["datadog-meta-lang"] == "python"
    assert "dd-api-key" not in record.fields["headers"]
    assert record.body == b"\x92\x90\x90"


def test_info_lists_trace_endpoints(agent):
    port, _ = agent
    status, payload = _request(port, "GET", "/info")
    assert status == 200
    assert set(payload["endpoints"]) == {"/v0.4/traces", "/v0.5/traces"}


def test_lifecycle_record():
    out = io.StringIO()
    fake_agent.Recorder(out=out).record("lifecycle", {"event": "ready"})
    (record,) = agent_log.parse_records(out.getvalue().splitlines())
    assert record.kind == "lifecycle"
    assert record.fields == {"event": "ready"}
    assert not record.is_trace_request


def test_dogstatsd_datagrams():
    out = io.StringIO()
    sock = fake_agent.serve_dogstatsd(0, fake_agent.Recorder(out=out))
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.sendto(
            b"hello.dog:1|d|#team:serverless,role:hello\ncount:21|c|@0.5|T1700000000",
            sock.getsockname(),
        )
        client.close()
        deadline = time.monotonic() + 5
        while not out.getvalue() and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        sock.close()

    (record,) = agent_log.parse_records(out.getvalue().splitlines())
    hello, count = agent_log.all_metrics([record])
    assert (hello.name, hello.value, hello.type) == ("hello.dog", 1, "d")
    assert hello.tags == ["team:serverless", "role:hello"]
    assert (count.name, count.value, count.type, count.tags) == ("count", 21, "c", [])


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


def _trace_record(path, body):
    return agent_log.Record(kind="http", fields={"path": path}, body=body)


def test_decode_v04_traces():
    msgpack = pytest.importorskip("msgpack")
    record = _trace_record("/v0.4/traces", msgpack.packb([[SPAN]]))
    assert agent_log.all_traces([record]) == [[SPAN]]


def test_decode_v05_traces():
    msgpack = pytest.importorskip("msgpack")
    strings = ["", "svc", "aws.lambda", "res", "request_id", "abc"]
    strings += ["_sampling_priority_v1", "serverless"]
    span = [1, 2, 3, 1, 2, 0, 3, 4, 0, {4: 5}, {6: 1}, 7]
    record = _trace_record("/v0.5/traces", msgpack.packb([strings, [[span]]]))
    assert agent_log.all_traces([record]) == [[SPAN]]
