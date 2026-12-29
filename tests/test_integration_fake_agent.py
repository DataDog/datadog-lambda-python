"""Offline tests for the fake agent (tests/integration/fake_agent) and the code
that reads its records back (tests/integration/products/agent_log.py)."""

import http.client
import importlib.util
import io
import json
import socket
import sys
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


# What scripts/run_integration_tests.sh writes to fake_agent/info.json, cut down
INFO = {
    "endpoints": [
        "/v0.4/traces",
        "/v0.5/traces",
        "/profiling/v1/input",
        "/info",
        "/evp_proxy/v2/",
    ],
    "client_drop_p0s": False,
}


@pytest.fixture
def start_agent():
    """Starts a fake agent HTTP server serving the given /info, and returns
    its port and the stream it records to."""
    servers = []

    def start(info=INFO, **kwargs):
        out = io.StringIO()
        server = fake_agent.serve_http(0, fake_agent.Recorder(out=out), info, **kwargs)
        servers.append(server)
        return server.server_address[1], out

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def agent(start_agent):
    return start_agent()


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


def test_chunked_request_is_recorded(agent):
    port, out = agent
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(
            "POST",
            "/profiling/v1/input",
            body=iter([b"first ", b"second"]),
            encode_chunked=True,
        )
        assert connection.getresponse().read() == b"{}"
        # The connection stays usable: the whole chunked body was read.
        connection.request("GET", "/info")
        assert connection.getresponse().status == 200
    finally:
        connection.close()

    profile, info = agent_log.parse_records(out.getvalue().splitlines())
    assert profile.path == "/profiling/v1/input"
    assert profile.body == b"first second"
    assert info.path == "/info"


@pytest.mark.parametrize(
    "rest",
    [b"8\r\nabc", b"", b"not-a-size"],
    ids=["short-chunk", "no-size-line", "bad-size-line"],
)
def test_cut_off_chunked_request_is_recorded(agent, rest):
    port, out = agent
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(
            b"POST /profiling/v1/input HTTP/1.1\r\nHost: x\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n" + rest
        )
        sock.shutdown(socket.SHUT_WR)
        # The server closes the connection once it has recorded the request.
        while sock.recv(1024):
            pass

    (record,) = agent_log.parse_records(out.getvalue().splitlines())
    assert record.fields["truncated"] is True
    assert record.body.startswith(b"first")


def test_info_returns_the_extension_response(agent):
    port, _ = agent
    assert _request(port, "GET", "/info") == (200, INFO)


def test_load_info_reads_the_file(tmp_path):
    info_file = tmp_path / "info.json"
    info_file.write_text(json.dumps(INFO))
    assert fake_agent._load_info(str(info_file)) == INFO


def test_load_info_fails_without_the_file(tmp_path):
    # No made-up fallback, which could hide endpoints the extension dropped.
    with pytest.raises(RuntimeError, match="run_integration_tests.sh"):
        fake_agent._load_info(str(tmp_path / "missing.json"))


def test_flag_config_served_if_the_extension_does(start_agent):
    path = fake_agent.FLAG_CONFIG_ENDPOINT
    flag_config = fake_agent._load_flag_config()
    info = dict(INFO, endpoints=INFO["endpoints"] + [path])
    port, _ = start_agent(info, flag_config=flag_config)
    assert _request(port, "GET", path + "?a=b") == (200, flag_config)

    port, _ = start_agent(flag_config=flag_config)
    status, _ = _request(port, "GET", path)
    assert status == 404


def test_unsupported_endpoint_returns_404(agent):
    port, out = agent
    status, payload = _request(port, "POST", "/not/in/info", body=b"{}")
    assert status == 404
    assert "error" in payload
    (record,) = agent_log.parse_records(out.getvalue().splitlines())
    assert record.fields["status"] == 404
    assert not record.is_accepted_request


def test_evp_proxy_serves_only_listed_paths(start_agent):
    # As in the extension, /evp_proxy/v2/ is for discovery, not a prefix.
    llmobs = "/evp_proxy/v2/api/v2/llmobs"
    port, _ = start_agent({"endpoints": ["/evp_proxy/v2/", llmobs]})
    assert _request(port, "POST", llmobs, body=b"{}")[0] == 200
    unlisted = "/evp_proxy/v2/api/intake/llm-obs/v2/eval-metric"
    assert _request(port, "POST", unlisted, body=b"{}")[0] == 404


def test_rejected_trace_request_is_not_read_back(start_agent):
    # If the extension drops an endpoint, its payloads must not satisfy the tests.
    port, out = start_agent({"endpoints": ["/v0.4/traces"]})
    assert _request(port, "PUT", "/v0.4/traces", body=b"\x90")[0] == 200
    assert _request(port, "PUT", "/v0.5/traces", body=b"\x92\x90\x90")[0] == 404
    accepted, rejected = agent_log.parse_records(out.getvalue().splitlines())
    assert accepted.is_trace_request
    assert not rejected.is_trace_request


def test_lifecycle_record():
    out = io.StringIO()
    fake_agent.Recorder(out=out).record("lifecycle", {"event": "ready"})
    (record,) = agent_log.parse_records(out.getvalue().splitlines())
    assert record.kind == "lifecycle"
    assert record.fields == {"event": "ready"}
    assert not record.is_trace_request


def test_dogstatsd_recorded_before_next_http_request():
    out = io.StringIO()
    recorder = fake_agent.Recorder(out=out)
    dogstatsd = fake_agent.DogStatsD(0, recorder)
    server = fake_agent.serve_http(0, recorder, INFO, before_request=dogstatsd.drain)
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.sendto(
            b"hello.dog:1|d|#team:serverless,role:hello\ncount:21|c|@0.5|T1700000000",
            dogstatsd.sock.getsockname(),
        )
        client.close()
        # As the tracer does at the end of an invocation, after the metrics.
        _request(server.server_address[1], "PUT", "/v0.5/traces", body=b"\x92\x90\x90")
    finally:
        server.shutdown()
        server.server_close()
        dogstatsd.sock.close()

    # Recorded synchronously, before the trace request.
    datagram, trace = agent_log.parse_records(out.getvalue().splitlines())
    assert trace.is_trace_request
    hello, count = agent_log.all_metrics([datagram])
    assert (hello.name, hello.value, hello.type) == ("hello.dog", 1, "d")
    assert hello.tags == ["team:serverless", "role:hello"]
    assert (count.name, count.value, count.type, count.tags) == ("count", 21, "c", [])


def _chunked_lines(body, chunk_size=1000):
    out = io.StringIO()
    recorder = fake_agent.Recorder(out=out, chunk_size=chunk_size)
    recorder.record("http", {"path": "/profiling/v1/input"}, body)
    return out.getvalue().splitlines()


def test_large_body_is_split_and_reassembled():
    body = bytes(range(256)) * 40
    lines = _chunked_lines(body)
    assert len(lines) > 1
    (record,) = agent_log.parse_records(lines)
    assert record.path == "/profiling/v1/input"
    assert record.body == body


def test_record_with_missing_chunks_is_skipped():
    lines = _chunked_lines(b"x" * 5000)
    assert agent_log.parse_records(lines[:-1]) == []


def test_truncated_line_fails_clearly():
    (line,) = _chunked_lines(b"x" * 100, chunk_size=1000)
    with pytest.raises(agent_log.MalformedRecordError, match="truncated"):
        agent_log.parse_records([line[:50]])
