"""Offline tests for the integration test harness parsers (no AWS needed)."""

import base64
import gzip
import json
import re
from pathlib import Path

import pytest

from tests.integration.harness.intake import MARKER, decompress, parse_requests
from tests.integration.harness.logs import parse_report, split_invocations

SNAPSHOTS = Path(__file__).parent / "integration" / "snapshots" / "logs"

RID_1 = "11111111-1111-1111-1111-111111111111"
RID_2 = "22222222-2222-2222-2222-222222222222"


def _span(name, trace_id, span_id, parent_id, **meta):
    return {
        "name": name,
        "service": "svc",
        "resource": name,
        "trace_id": "%016X" % trace_id,
        "span_id": "%016X" % span_id,
        "parent_id": "%016X" % parent_id,
        "meta": meta,
        "metrics": {},
        "error": 0,
    }


def _stream():
    trace = {"traces": [[_span("aws.lambda", 0xAB, 0x2, 0x1, cold_start="true")]]}
    return [
        "INIT_START Runtime Version: python:3.13.v20\tRuntime Version ARN: arn:aws:lambda:...\n",
        "init message\n",
        "START RequestId: %s Version: $LATEST\n" % RID_1,
        json.dumps(
            {"m": "hello.dog", "v": 1, "e": 1700000000, "t": ["team:serverless"]}
        )
        + "\n",
        json.dumps(trace) + "\n",
        'HTTP GET https://datadoghq.com/ Headers: ["Accept:*/*","traceparent:00-0000000000000000000000000000ab-0000000000000002-01"] Data: {}\n',
        "END RequestId: %s\n" % RID_1,
        "REPORT RequestId: %s\tDuration: 12.34 ms\tBilled Duration: 13 ms\tMemory Size: 1024 MB\t"
        "Max Memory Used: 80 MB\tInit Duration: 456.78 ms\t\n" % RID_1,
        "START RequestId: %s Version: $LATEST\n" % RID_2,
        "[ERROR]\t2024-01-01T00:00:00Z\t%s\tsomething broke\n" % RID_2,
        "END RequestId: %s\n" % RID_2,
    ]


def test_split_invocations_groups_by_request_id():
    invs = split_invocations(_stream())
    assert set(invs) == {RID_1, RID_2}

    first = invs[RID_1]
    assert first.complete
    assert first.init_lines[0].startswith("INIT_START")
    assert [s.name for s in first.spans] == ["aws.lambda"]
    assert first.spans[0].trace_id == 0xAB
    assert first.spans[0].parent_id == 0x1
    assert first.spans[0].meta["cold_start"] == "true"
    assert [(m.name, m.value, m.tag("team")) for m in first.metrics] == [
        ("hello.dog", 1, "serverless")
    ]
    assert first.http_requests[0].headers["traceparent"].startswith("00-")
    assert first.http_requests[0].data == {}
    assert first.report.init_duration_ms == 456.78
    # Only the INIT_START platform line is dropped; the function's own init output stays.
    assert first.unexpected_lines() == ["init message"]

    second = invs[RID_2]
    assert not second.complete  # no REPORT yet
    assert second.init_lines == []
    assert second.unexpected_lines() == [
        "[ERROR]\t2024-01-01T00:00:00Z\t%s\tsomething broke" % RID_2
    ]
    # A REPORT without "Init Duration" (a warm invocation) has no init duration.
    warm = parse_report(
        "REPORT RequestId: %s\tDuration: 1.00 ms\tBilled Duration: 2 ms\t" % RID_1
    )
    assert warm.duration_ms == 1.0 and warm.init_duration_ms is None


def _snapshot_as_cloudwatch_lines(path):
    """Turn a normalized, pretty-printed snapshot back into one-line-per-event
    CloudWatch output, with synthetic request IDs."""
    out, buf, n = [], [], 0
    for line in path.read_text().splitlines():
        if buf:
            buf.append(line)
            if line == "}":
                out.append(" ".join(buf))
                buf = []
        elif line == "{":
            buf = [line]
        elif line == "START":
            n += 1
            out.append(
                "START RequestId: %08d-0000-0000-0000-000000000000 Version: $LATEST" % n
            )
        elif line.startswith("END "):
            out.append("END RequestId: %08d-0000-0000-0000-000000000000" % n)
            out.append(
                "REPORT RequestId: %08d-0000-0000-0000-000000000000\tDuration: 1.00 ms"
                % n
            )
        else:
            out.append(line)
    # Normalized numbers ("e": XXXX) are not valid JSON; quote them.
    return [re.sub(r'(": )XXXX(?=[ ,}\]])', r'\1"XXXX"', line) for line in out]


def test_parses_real_snapshot_output():
    lines = _snapshot_as_cloudwatch_lines(SNAPSHOTS / "async-metrics_python313.log")
    invs = split_invocations(lines)
    assert len(invs) == 10
    for inv in invs.values():
        assert len(inv.spans_named("aws.lambda")) == 1
        assert len(inv.spans_named("requests.request")) == 2
        assert inv.metrics_named("hello.dog")
        # The old sed normalization truncates HTTP lines before "Data:", so they
        # are not checked here; test_split_invocations_groups_by_request_id is.


def _intake_line(request_id, chunk, chunks, body_b64, **extra):
    record = {
        "id": request_id,
        "method": "POST",
        "path": "//api/v0.2/traces",
        "query": "",
        "headers": {"content-encoding": "gzip"},
        "chunk": chunk,
        "chunks": chunks,
        "body_b64": body_b64,
    }
    record.update(extra)
    return "2024-01-01T00:00:00Z\trequest-id\tINFO\t" + MARKER + json.dumps(record)


def test_parse_intake_requests_reassembles_chunks():
    body = gzip.compress(b"payload-with-function-name")
    b64 = base64.b64encode(body).decode()
    half = len(b64) // 2
    lines = [
        "unrelated line",
        _intake_line("a", 1, 2, b64[half:]),
        _intake_line("a", 0, 2, b64[:half]),
        _intake_line("b", 0, 2, b64[:half]),  # incomplete, dropped
    ]
    requests = parse_requests(lines)
    assert [r.id for r in requests] == ["a"]
    assert requests[0].normalized_path == "/api/v0.2/traces"
    assert requests[0].body == b"payload-with-function-name"

    # Identity and raw/zlib deflate bodies, for the other Content-Encodings.
    import zlib

    assert decompress(b"x", "") == b"x"
    assert decompress(zlib.compress(b"x"), "deflate") == b"x"


def test_requirements_markers_resolved_for_target_runtime():
    from tests.integration.harness.requirements import resolve

    source = (Path(__file__).parent / "integration" / "requirements.txt").read_text()
    lines = source.splitlines()
    assert "requests==2.32.4" in resolve(lines, "3.8", "amd64")
    assert "requests==2.33.1" not in resolve(lines, "3.8", "amd64")
    assert "requests==2.33.1" in resolve(lines, "3.13", "arm64")
    assert all(";" not in r for r in resolve(lines, "3.13", "arm64"))


def test_settings_repr_hides_api_key():
    from tests.integration.harness.settings import Settings

    s = Settings(
        python_version="3.13",
        arch="amd64",
        region="eu-west-1",
        run_id="abcd",
        dd_api_key="super-secret-key",
        dd_api_key_secret_arn="",
        extension_layer_version="105",
        existing_stack=None,
        keep_stack=False,
    )
    assert "super-secret-key" not in repr(s)


def _load_mock_intake():
    import importlib.machinery
    import importlib.util

    path = Path(__file__).parent / "integration" / "mock_intake" / "mock-intake"
    loader = importlib.machinery.SourceFileLoader("mock_intake_extension", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def test_mock_intake_extension_records_requests(capsys):
    import urllib.request

    mock_intake = _load_mock_intake()
    server = mock_intake.serve(0)
    try:
        port = server.server_address[1]
        body = gzip.compress(b"x" * 400000)  # several log-line chunks
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/v0.2/traces?a=b" % port,
            data=body,
            headers={"Content-Encoding": "gzip", "DD-API-KEY": "secret"},
        )
        assert urllib.request.urlopen(req, timeout=5).status == 202
        validate = "http://127.0.0.1:%d/api/v1/validate" % port
        assert json.loads(urllib.request.urlopen(validate, timeout=5).read()) == {
            "valid": True
        }
    finally:
        server.shutdown()

    out = capsys.readouterr().out
    assert "secret" not in out
    requests = parse_requests(out.splitlines())
    assert [(r.method, r.normalized_path, r.query) for r in requests] == [
        ("POST", "/api/v0.2/traces", "a=b")
    ]
    assert requests[0].body == b"x" * 400000


def _ctx():
    from tests.integration.harness.snapshots import Context

    return Context(
        function_name="integration-tests-python-ab12cd34-sync-metrics_python313",
        request_id=RID_1,
        account_id="123456789012",
        runtime="python3.13",
        runtime_key="python313",
    )


def test_normalize_spans_keeps_structure_and_hides_run_values():
    from tests.integration.harness.snapshots import normalize_spans

    fn = _ctx().function_name
    root = _span("aws.apigateway", 1, 10, 0)
    root["resource"] = "GET /"
    lam = _span(
        "aws.lambda",
        1,
        11,
        10,
        request_id=RID_1,
        function_arn="arn:aws:lambda:eu-west-1:123456789012:function:" + fn,
        **{"runtime-id": "c0ffee", "datadog_lambda": "8.130.0", "cold_start": "true"}
    )
    lam["resource"] = fn
    lam["metrics"] = {"process_id": 42, "_dd.top_level": 1}
    req = _span("requests.request", 1, 12, 11, **{"http.url": "https://x/"})
    req["meta"]["http.useragent"] = "python-requests/2.33.1"

    # Only the library's own clients have their versions normalized. A browser or
    # curl user agent comes from the fixed input event, so it is compared exactly.
    root["meta"]["http.useragent"] = "curl/7.64.1"

    spans = normalize_spans([req, lam, root], _ctx())
    by_name = {s["name"]: s for s in spans}
    assert by_name["aws.apigateway"]["meta"]["http.useragent"] == "curl/7.64.1"
    assert by_name["aws.apigateway"]["parent"] is None
    assert by_name["aws.lambda"]["parent"] == "aws.apigateway GET /"
    assert by_name["requests.request"]["parent"] == "aws.lambda <function_name>"
    meta = by_name["aws.lambda"]["meta"]
    assert meta["request_id"] == "<request_id>"
    assert meta["function_arn"] == (
        "arn:aws:lambda:eu-west-1:<account_id>:function:<function_name>"
    )
    assert meta["runtime-id"] == "<uuid>"
    assert meta["datadog_lambda"] == "<version>"
    assert meta["cold_start"] == "true"  # compared exactly
    assert by_name["aws.lambda"]["metrics"] == {
        "process_id": "<pid>",
        "_dd.top_level": 1,
    }
    assert by_name["requests.request"]["meta"]["http.useragent"] == (
        "python-requests/X"
    )
    assert (
        "span_id" not in by_name["aws.lambda"] and "start" not in by_name["aws.lambda"]
    )


def test_normalize_requests_checks_header_formats():
    from tests.integration.harness.logs import HttpRequest
    from tests.integration.harness.snapshots import normalize_requests

    good = HttpRequest(
        method="GET",
        url="https://datadoghq.com/",
        headers={
            "traceparent": "00-" + "a" * 32 + "-" + "b" * 16 + "-01",
            "tracestate": "dd=p:" + "b" * 16 + ";s:1;t.dm:-0;t.tid:" + "c" * 16,
            "User-Agent": "datadogpy/0.52.0 (python 3.13.1; os linux; arch x86_64)",
            "DD-API-KEY": "secret",
            "Content-Length": "123",
        },
        data={
            "series": [
                {
                    "metric": "hello.dog",
                    "points": [[1700000000, [1]]],
                    "tags": ["dd_lambda_layer:datadog-python313_8.130.0.dev0"],
                }
            ]
        },
    )
    bad = HttpRequest("GET", "https://x/", {"traceparent": "garbage"}, {})
    out = {r["url"]: r for r in normalize_requests([good, bad], _ctx())}
    headers = out["https://datadoghq.com/"]["headers"]
    assert headers["traceparent"] == "00-<trace_id>-<span_id>-01"
    assert headers["tracestate"] == "dd=p:<span_id>;s:1;t.dm:-0;t.tid:<hex>"
    # The OpenTelemetry random value differs for every trace.
    with_rv = HttpRequest(
        "GET",
        "https://rv/",
        {
            "tracestate": "dd=p:%s;s:1;t.dm:-0;t.tid:%s,ot=rv:c3fce776e0eb44;th:0"
            % ("b" * 16, "c" * 16)
        },
        {},
    )
    rv_headers = normalize_requests([with_rv], _ctx())[0]["headers"]
    assert (
        rv_headers["tracestate"]
        == "dd=p:<span_id>;s:1;t.dm:-0;t.tid:<hex>,ot=rv:<hex>;th:0"
    )
    assert headers["User-Agent"] == "datadogpy/X (python X; os linux; arch <arch>)"
    assert headers["DD-API-KEY"] == "<redacted>"
    assert headers["Content-Length"] == "<n>"
    series = out["https://datadoghq.com/"]["data"]["series"][0]
    assert series["points"] == [["<ts>", [1]]]
    assert series["tags"] == ["dd_lambda_layer:datadog-<runtime_key>_<version>"]
    # A malformed header is kept as-is, so it shows up in the diff.
    assert out["https://x/"]["headers"]["traceparent"] == "garbage"


def test_span_snapshot_keeps_unmodeled_fields_and_span_pointers():
    from tests.integration.harness.snapshots import normalize_spans

    raw = _span("aws.s3", 1, 10, 0)
    raw["span_links"] = [
        {
            "trace_id": "0" * 32,
            "span_id": "0" * 16,
            "attributes": {"ptr.kind": "aws.s3.object", "ptr.hash": "1dc3"},
        },
        {"trace_id": "a" * 32, "span_id": "b" * 16, "attributes": {}},
    ]
    raw["span_events"] = [{"name": "exception"}]  # a field the harness doesn't model
    (span,) = normalize_spans([raw], _ctx())
    assert span["span_links"][0]["attributes"]["ptr.kind"] == "aws.s3.object"
    assert span["span_links"][0]["span_id"] == "0" * 16
    assert span["span_links"][1]["span_id"] == "<id>"
    assert span["span_events"] == [{"name": "exception"}]
    assert not {"trace_id", "span_id", "parent_id", "start", "duration"} & set(span)


def test_metric_snapshot_keeps_unmodeled_fields():
    from tests.integration.harness.logs import Metric
    from tests.integration.harness.snapshots import normalize_metrics

    line = json.dumps(
        {
            "m": "aws.lambda.enhanced.invocations",
            "v": 1,
            "e": 1700000000,
            "t": ["runtime:python3.13", "datadog_lambda:v8.130.0"],
            "type": "distribution",
        }
    )
    invs = split_invocations(["START RequestId: %s Version: $LATEST" % RID_1, line])
    (metric,) = normalize_metrics(invs[RID_1].metrics, _ctx())
    assert metric == {
        "m": "aws.lambda.enhanced.invocations",
        "v": 1,
        "t": ["datadog_lambda:<version>", "runtime:<runtime>"],
        "type": "distribution",
    }

    # cold_start is normalized: warm and cold invocations give the same snapshot.
    warm = Metric("aws.lambda.enhanced.invocations", 1, ["cold_start:false"])
    cold = Metric("aws.lambda.enhanced.invocations", 1, ["cold_start:true"])
    assert normalize_metrics([warm], _ctx()) == normalize_metrics([cold], _ctx())


def test_shared_runtime_folds_into_parent_and_refuses_divergence(tmp_path, monkeypatch):
    from tests.integration.harness import snapshots as snap

    monkeypatch.setitem(snap.SHARED_RUNTIMES, "python39", "python38")
    assert snap.variants("python39", "amd64") == [
        "python39-amd64",
        "python39",
        "python38-amd64",
        "python38",
        "default",
    ]
    assert snap.variants("python310", "amd64") == [
        "python310-amd64",
        "python310",
        "default",
    ]
    keys = ["python310", "python38", "python39"]
    same = "same\n"
    for arch in snap.ARCHES:
        for rk, value in (
            ("python310", same),
            ("python38", "old\n"),
            ("python39", "old\n"),
        ):
            snap.write_current(
                "spans", rk, arch, "fn", "ev", {}, root=tmp_path
            ).write_text(value)

    snap.dedupe(keys, root=tmp_path, functions=["fn"], events=["ev"])
    files = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*.json"))
    assert not any("python39" in f for f in files), files
    assert (
        snap.resolve("spans", "python39", "amd64", "fn", "ev", tmp_path).read_text()
        == "old\n"
    )

    # python39 diverges from python38: dedupe must refuse rather than drop its file.
    snap.write_current(
        "spans", "python39", "amd64", "fn", "ev", {}, root=tmp_path
    ).write_text("new\n")
    before = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*.json"))
    with pytest.raises(ValueError, match="remove python39 from SHARED_RUNTIMES"):
        snap.dedupe(keys, root=tmp_path, functions=["fn"], events=["ev"])
    assert (
        sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*.json")) == before
    )


def test_split_attributes_init_and_trailing_output():
    from tests.integration.harness.logs import InvocationLogs

    stream = _stream() + [
        "REPORT RequestId: %s\tDuration: 1.00 ms\t" % RID_2,
        "[WARNING]\t2026-12-01T00:00:00.123Z\t%s\tshutting down" % RID_2,
    ]
    invs = split_invocations(stream)
    # INIT output is attributed to the first invocation.
    assert "init message" in invs[RID_1].other_lines
    assert any("something broke" in line for line in invs[RID_2].other_lines)
    # Output after the stream's last REPORT goes to the last invocation.
    assert any("shutting down" in line for line in invs[RID_2].other_lines)
    # Recognized lines are not repeated as "other".
    assert not any(line.startswith(("{", "HTTP ")) for line in invs[RID_1].other_lines)

    # Platform lines are dropped from the unexpected output; anything else is kept.
    inv = InvocationLogs(RID_1)
    inv.other_lines = [
        "INIT_START Runtime Version: python:3.13.v20",
        "EXTENSION\tName: datadog-agent\tState: Ready",
        "TELEMETRY\tSubscription: ok",
        "[WARNING]\t2026-12-01T00:00:00.123Z\t%s\tobject at 0xdeadbeef1234 leaked"
        % RID_1,
    ]
    assert inv.unexpected_lines() == [inv.other_lines[-1]]


def _dedupe_value(rk, arch, ev):
    """A scenario with every kind of override: python38 differs everywhere, python314
    differs on amd64 only, and event "b" differs everywhere. Function-level
    categories pass ev=None."""
    if ev == "b":
        return "exception\n"
    if rk == "python38":
        return "old\n"
    if (rk, arch) == ("python314", "amd64"):
        return "zstd\n"
    return "common\n"


@pytest.mark.parametrize(
    "category, expected_files",
    [
        (
            "spans",
            [
                "spans/default/fn/a.json",
                "spans/default/fn/b.json",
                "spans/default/fn/c.json",
                "spans/python38/fn/a.json",
                "spans/python38/fn/c.json",
                "spans/python314-amd64/fn/a.json",
                "spans/python314-amd64/fn/c.json",
            ],
        ),
        (
            "metrics",
            [
                "metrics/default/fn.json",
                "metrics/python38/fn.json",
                "metrics/python314-amd64/fn.json",
            ],
        ),
        (
            "requests",
            [
                "requests/default/fn.json",
                "requests/default/fn/b.json",
                "requests/python38/fn.json",
                "requests/python314-amd64/fn.json",
            ],
        ),
    ],
)
def test_dedupe_keeps_every_case_and_writes_only_needed_files(
    tmp_path, category, expected_files
):
    """Each layout folds into the fewest files, and every case still resolves to
    the content it had before dedupe."""
    from tests.integration.harness import snapshots as snap

    keys = ["python310", "python311", "python38", "python314"]
    events = ["a", "b", "c"]
    per_event = "event" in snap.LEVELS[category]
    cases = []
    for rk in keys:
        for arch in snap.ARCHES:
            for ev in events if per_event else [None]:
                value = _dedupe_value(rk, arch, ev)
                snap.write_current(
                    category, rk, arch, "fn", ev, {}, root=tmp_path
                ).write_text(value)
                cases.append((rk, arch, ev, value))

    snap.dedupe(keys, root=tmp_path, functions=["fn"], events=events)
    files = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*.json"))
    assert files == sorted(expected_files)
    for rk, arch, ev, value in cases:
        path = snap.resolve(category, rk, arch, "fn", ev, tmp_path)
        assert path.read_text() == value, (rk, arch, ev)


def test_user_agent_versions_only_normalized_for_known_clients():
    from tests.integration.harness.snapshots import _versions

    assert _versions("python-requests/2.33.1") == "python-requests/X"
    assert (
        _versions("datadogpy/0.52.1 (python 3.13.1; os linux; arch aarch64)")
        == "datadogpy/X (python X; os linux; arch <arch>)"
    )
    browser = "Mozilla/5.0 (Windows NT 10.0) Chrome/80.0.3987.132 Safari/537.36"
    assert _versions(browser) == browser
