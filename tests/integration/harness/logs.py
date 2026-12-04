"""Parse Lambda CloudWatch log lines into typed objects.

Pure Python, no AWS dependencies, so it is unit tested offline in
tests/test_integration_harness.py.

With DD_INTEGRATION_TEST=true and no extension, an invocation's logs contain:
  * one JSON line per trace payload:  {"traces": [[span, ...], ...]}
  * one JSON line per metric when DD_FLUSH_TO_LOG=true:
    {"m": name, "v": value, "e": epoch, "t": [tags]}
  * one line per outgoing `requests` call (datadog_lambda/patch.py):
    HTTP <METHOD> <url> Headers: [<"k:v">, ...] Data: <json>
  * the Lambda runtime's START / END / REPORT lines
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

_START_RE = re.compile(r"^START RequestId: (?P<id>[0-9a-fA-F-]+)")
_END_RE = re.compile(r"^END RequestId: (?P<id>[0-9a-fA-F-]+)")
_REPORT_RE = re.compile(r"^REPORT RequestId: (?P<id>[0-9a-fA-F-]+)")
_REPORT_FIELD_RE = re.compile(r"(?P<key>[A-Za-z ]+): (?P<value>[0-9.]+) (?:ms|MB)")
# Lines written by the Lambda platform, not by the library or the function.
_PLATFORM_LINE_RES = [
    re.compile(p)
    for p in (
        r"^INIT_START ",
        r"^INIT_REPORT ",
        r"^EXTENSION\s",
        r"^TELEMETRY\s",
        r"init complete at epoch",  # preview runtimes
        r"main started at epoch",  # preview runtimes
        r"\[tls-profile\]",  # preview runtimes
    )
]
_HTTP_RE = re.compile(
    r"^HTTP (?P<method>[A-Z]+) (?P<url>\S+) Headers: (?P<headers>\[.*?\]) Data: (?P<data>.*)$"
)


def parse_id(value: Any) -> int:
    """Normalize a trace/span ID from the log writer (hex string) to an int."""
    if isinstance(value, int):
        return value
    return int(str(value), 16)


@dataclass
class Span:
    raw: Dict[str, Any]

    @property
    def name(self) -> str:
        return self.raw["name"]

    @property
    def service(self) -> str:
        return self.raw.get("service")

    @property
    def resource(self) -> str:
        return self.raw.get("resource")

    @property
    def type(self) -> Optional[str]:
        return self.raw.get("type")

    @property
    def error(self) -> int:
        return self.raw.get("error", 0)

    @property
    def meta(self) -> Dict[str, str]:
        return self.raw.get("meta", {})

    @property
    def metrics(self) -> Dict[str, float]:
        return self.raw.get("metrics", {})

    @property
    def trace_id(self) -> int:
        return parse_id(self.raw["trace_id"])

    @property
    def span_id(self) -> int:
        return parse_id(self.raw["span_id"])

    @property
    def parent_id(self) -> int:
        return parse_id(self.raw.get("parent_id", 0))

    def __repr__(self) -> str:
        return "Span(name=%r, service=%r, resource=%r)" % (
            self.name,
            self.service,
            self.resource,
        )


@dataclass
class Metric:
    name: str
    value: float
    tags: List[str]
    timestamp: Optional[float] = None
    # The whole logged object, so snapshots also see fields not modeled here.
    raw: Dict[str, Any] = field(default_factory=dict)

    def tag(self, key: str) -> Optional[str]:
        prefix = key + ":"
        for t in self.tags:
            if t.startswith(prefix):
                return t[len(prefix) :]
        return None


@dataclass
class HttpRequest:
    method: str
    url: str
    headers: Dict[str, str]
    data: Any


@dataclass
class Report:
    duration_ms: Optional[float] = None
    billed_duration_ms: Optional[float] = None
    memory_size_mb: Optional[float] = None
    max_memory_used_mb: Optional[float] = None
    init_duration_ms: Optional[float] = None


@dataclass
class InvocationLogs:
    request_id: str
    lines: List[str] = field(default_factory=list)
    # Lines logged during INIT, before this invocation's START line. Only set
    # for the first invocation in an execution environment.
    init_lines: List[str] = field(default_factory=list)
    report: Optional[Report] = None
    spans: List[Span] = field(default_factory=list)
    metrics: List[Metric] = field(default_factory=list)
    http_requests: List[HttpRequest] = field(default_factory=list)
    # Lines that are none of the above, nor the runtime's START/END/REPORT
    # (warnings, prints, unparseable output...), in order.
    other_lines: List[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return self.report is not None

    def spans_named(self, name: str) -> List[Span]:
        return [s for s in self.spans if s.name == name]

    def metrics_named(self, name: str) -> List[Metric]:
        return [m for m in self.metrics if m.name == name]

    def unexpected_lines(self) -> List[str]:
        """Everything the parser did not recognize, minus Lambda platform lines:
        warnings, prints, tracebacks, and any other unexpected output."""
        return [
            line
            for line in self.other_lines
            if not any(r.search(line) for r in _PLATFORM_LINE_RES)
        ]


def parse_report(line: str) -> Report:
    fields = {
        m.group("key").strip(): float(m.group("value"))
        for m in _REPORT_FIELD_RE.finditer(line)
    }
    return Report(
        duration_ms=fields.get("Duration"),
        billed_duration_ms=fields.get("Billed Duration"),
        memory_size_mb=fields.get("Memory Size"),
        max_memory_used_mb=fields.get("Max Memory Used"),
        init_duration_ms=fields.get("Init Duration"),
    )


def parse_http_request(line: str) -> Optional[HttpRequest]:
    match = _HTTP_RE.match(line)
    if not match:
        return None
    headers = {}
    for item in json.loads(match.group("headers")):
        key, _, value = item.partition(":")
        headers[key] = value
    try:
        data = json.loads(match.group("data"))
    except ValueError:
        data = match.group("data")
    return HttpRequest(
        method=match.group("method"),
        url=match.group("url"),
        headers=headers,
        data=data,
    )


def _parse_json(line: str) -> Optional[Any]:
    if not line.startswith("{"):
        return None
    try:
        return json.loads(line)
    except ValueError:
        return None


def _absorb(inv: InvocationLogs, line: str) -> None:
    obj = _parse_json(line)
    if isinstance(obj, dict):
        if "traces" in obj:
            for trace in obj["traces"]:
                inv.spans.extend(Span(raw) for raw in trace)
            return
        if "m" in obj and "v" in obj:
            inv.metrics.append(
                Metric(
                    name=obj["m"],
                    value=obj["v"],
                    tags=obj.get("t", []),
                    timestamp=obj.get("e"),
                    raw=obj,
                )
            )
            return
    request = parse_http_request(line)
    if request:
        inv.http_requests.append(request)
        return
    inv.other_lines.append(line)


def split_invocations(stream_lines: List[str]) -> Dict[str, InvocationLogs]:
    """Group the lines of ONE log stream (one execution environment) by request ID.

    Lines before the first START (the INIT phase) are attached to the first
    invocation as `init_lines`; lines between invocations go to the next one's
    `init_lines`, and lines after the last REPORT to the last invocation.
    """
    invocations: Dict[str, InvocationLogs] = {}
    pending_init: List[str] = []
    current: Optional[InvocationLogs] = None
    last: Optional[InvocationLogs] = None

    for raw in stream_lines:
        line = raw.rstrip("\n")
        if not line:
            continue
        start = _START_RE.match(line)
        if start:
            current = invocations.setdefault(
                start.group("id"), InvocationLogs(start.group("id"))
            )
            current.init_lines.extend(pending_init)
            pending_init = []
            continue
        report = _REPORT_RE.match(line)
        if report:
            inv = invocations.setdefault(
                report.group("id"), InvocationLogs(report.group("id"))
            )
            inv.report = parse_report(line)
            current = None
            last = inv
            continue
        if _END_RE.match(line):
            continue
        if current is None:
            # INIT phase (or output between invocations, attributed to the next one)
            pending_init.append(line)
            continue
        current.lines.append(line)
        _absorb(current, line)

    # Output after the stream's last REPORT (e.g. at shutdown) belongs to the
    # last invocation; nothing else could have produced it.
    if pending_init and last is not None:
        last.lines.extend(pending_init)
        for line in pending_init:
            _absorb(last, line)

    for inv in invocations.values():
        for line in inv.init_lines:
            _absorb(inv, line)
    return invocations
