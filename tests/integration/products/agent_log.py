"""Read back what the fake agent (tests/integration/fake_agent) recorded.

The fake agent writes each request and datagram it receives to the function's
logs as FAKE_AGENT_RECORD lines. This module reassembles them and decodes the
payloads the tests assert on. Kept free of AWS calls so it can be unit tested
offline (tests/test_integration_fake_agent.py).
"""

from __future__ import annotations

import base64
import gzip
import json
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional

MARKER = "FAKE_AGENT_RECORD "

# Field order of a span in the v0.5 trace format, where strings are indexes
# into a table sent with the payload.
_V05_SPAN_FIELDS = (
    "service",
    "name",
    "resource",
    "trace_id",
    "span_id",
    "parent_id",
    "start",
    "duration",
    "error",
    "meta",
    "metrics",
    "type",
)
_V05_STRING_FIELDS = ("service", "name", "resource", "type")


@dataclass
class Record:
    id: str
    kind: str  # "http", "dogstatsd" or "lifecycle"
    fields: Dict = field(default_factory=dict)
    raw_body: bytes = b""

    @property
    def path(self) -> str:
        return self.fields.get("path", "")

    @property
    def port(self) -> Optional[int]:
        return self.fields.get("port")

    @property
    def headers(self) -> Dict[str, str]:
        return self.fields.get("headers") or {}

    @property
    def body(self) -> bytes:
        """The body with any Content-Encoding removed."""
        return decompress(self.raw_body, self.headers.get("content-encoding", ""))


def parse_records(lines: List[str]) -> List[Record]:
    """Build records from log lines, in the order they were written.

    Ignores unrelated lines and drops records whose chunks are not all
    present (yet)."""
    parts: Dict[str, Dict] = {}
    order: List[str] = []
    for line in lines:
        index = line.find(MARKER)
        if index < 0:
            continue
        try:
            line_record = json.loads(line[index + len(MARKER) :])
        except ValueError:
            continue
        entry = parts.get(line_record["id"])
        if entry is None:
            entry = parts[line_record["id"]] = {"first": line_record, "chunks": {}}
            order.append(line_record["id"])
        entry["chunks"][line_record["chunk"]] = line_record["body_b64"]

    records = []
    for record_id in order:
        entry = parts[record_id]
        first = entry["first"]
        if len(entry["chunks"]) != first["chunks"]:
            continue
        body_b64 = "".join(entry["chunks"][i] for i in range(first["chunks"]))
        fields = {
            k: v
            for k, v in first.items()
            if k not in ("id", "kind", "chunk", "chunks", "body_b64")
        }
        records.append(
            Record(
                id=record_id,
                kind=first["kind"],
                fields=fields,
                raw_body=base64.b64decode(body_b64),
            )
        )
    return records


def decompress(data: bytes, encoding: str) -> bytes:
    encoding = (encoding or "").strip().lower()
    if encoding in ("", "identity"):
        return data
    if encoding == "gzip":
        return gzip.decompress(data)
    if encoding == "deflate":
        try:
            return zlib.decompress(data)
        except zlib.error:
            return zlib.decompress(data, -zlib.MAX_WBITS)
    if encoding == "zstd":
        import zstandard

        return zstandard.ZstdDecompressor().decompressobj().decompress(data)
    raise ValueError("unsupported Content-Encoding %r" % encoding)


def _text(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


def decode_traces(record: Record) -> List[List[Dict]]:
    """Decode a /v0.4/traces or /v0.5/traces request into traces, each a list
    of spans as dicts with v0.4 field names."""
    import msgpack

    payload = msgpack.unpackb(record.body, raw=False, strict_map_key=False)
    if record.path == "/v0.4/traces":
        return payload
    if record.path == "/v0.5/traces":
        strings, traces = payload
        strings = [_text(s) for s in strings]
        decoded = []
        for trace in traces:
            spans = []
            for values in trace:
                span = dict(zip(_V05_SPAN_FIELDS, values))
                for name in _V05_STRING_FIELDS:
                    span[name] = strings[span[name]]
                span["meta"] = {strings[k]: strings[v] for k, v in span["meta"].items()}
                span["metrics"] = {strings[k]: v for k, v in span["metrics"].items()}
                spans.append(span)
            decoded.append(spans)
        return decoded
    raise ValueError("not a trace request: %s" % record.path)


def all_traces(records: List[Record]) -> List[List[Dict]]:
    traces = []
    for record in records:
        if record.kind == "http" and record.path in ("/v0.4/traces", "/v0.5/traces"):
            traces.extend(decode_traces(record))
    return traces


@dataclass
class Metric:
    name: str
    value: float
    type: str
    tags: List[str]


def decode_dogstatsd(record: Record) -> List[Metric]:
    """Decode a DogStatsD datagram: name:value|type[|@rate][|#tags][|T<ts>],
    one metric per line."""
    metrics = []
    for line in record.raw_body.decode("utf-8", "replace").splitlines():
        if not line or line.startswith(("_e{", "_sc|")):
            continue
        name_value, _, rest = line.partition("|")
        name, _, value = name_value.partition(":")
        parts = rest.split("|")
        tags: List[str] = []
        for part in parts[1:]:
            if part.startswith("#"):
                tags = part[1:].split(",")
        metrics.append(Metric(name=name, value=float(value), type=parts[0], tags=tags))
    return metrics


def all_metrics(records: List[Record]) -> List[Metric]:
    metrics = []
    for record in records:
        if record.kind == "dogstatsd":
            metrics.extend(decode_dogstatsd(record))
    return metrics
