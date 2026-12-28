"""Read back what the fake agent (tests/integration/fake_agent) recorded.

The fake agent writes each request and datagram it receives to the function's
logs as a FAKE_AGENT_RECORD line. This module parses those lines and decodes
the payloads the tests assert on. Kept free of AWS calls so it can be unit
tested offline (tests/test_integration_fake_agent.py).
"""

from __future__ import annotations

import base64
import gzip
import json
from dataclasses import dataclass, field
from typing import Dict, List

MARKER = "FAKE_AGENT_RECORD "
TRACE_PATHS = ("/v0.4/traces", "/v0.5/traces")


@dataclass
class Record:
    kind: str  # "http", "dogstatsd" or "lifecycle"
    fields: Dict = field(default_factory=dict)
    body: bytes = b""

    @property
    def path(self) -> str:
        return self.fields.get("path", "")

    @property
    def is_accepted_request(self) -> bool:
        """An HTTP request to an endpoint the extension supports. The fake agent
        rejects others with a 404, so their data would be lost in production."""
        return self.kind == "http" and self.fields.get("status") != 404

    @property
    def is_trace_request(self) -> bool:
        return self.is_accepted_request and self.path in TRACE_PATHS


class MalformedRecordError(ValueError):
    pass


def parse_records(lines: List[str]) -> List[Record]:
    """Build records from log lines, in the order they were written.

    Ignores unrelated lines, and records whose chunks have not all reached
    CloudWatch yet. Raises MalformedRecordError for a line that is not a valid
    record, for example one CloudWatch truncated."""
    chunks: Dict[str, Dict[int, Dict]] = {}
    order: List[str] = []
    for line in lines:
        index = line.find(MARKER)
        if index < 0:
            continue
        try:
            fields = json.loads(line[index + len(MARKER) :])
            record_id, chunk = fields["id"], fields["chunk"]
        except (ValueError, KeyError) as e:
            raise MalformedRecordError(
                "fake agent record is not valid (%s; truncated by CloudWatch?): "
                "%.200s... (%d characters)" % (e, line, len(line))
            )
        if record_id not in chunks:
            chunks[record_id] = {}
            order.append(record_id)
        chunks[record_id][chunk] = fields

    records = []
    for record_id in order:
        parts = chunks[record_id]
        first = parts[min(parts)]
        if len(parts) != first["chunks"]:
            continue
        body_b64 = "".join(parts[i]["body_b64"] for i in range(first["chunks"]))
        fields = {
            k: v
            for k, v in first.items()
            if k not in ("kind", "id", "chunk", "chunks", "body_b64")
        }
        records.append(
            Record(kind=first["kind"], body=base64.b64decode(body_b64), fields=fields)
        )
    return records


def json_body(record: Record):
    """A request's JSON body, decompressed if it is gzipped."""
    if record.fields.get("truncated"):
        raise ValueError(
            "request to %s was cut off after %d bytes (client closed the "
            "connection)" % (record.path, len(record.body))
        )
    body = record.body
    encoding = record.fields.get("headers", {}).get("content-encoding") or ""
    if encoding.lower() == "gzip":
        body = gzip.decompress(body)
    return json.loads(body)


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


def decode_traces(record: Record) -> List[List[Dict]]:
    """Decode a trace request into traces, each a list of spans as dicts with
    v0.4 field names."""
    if not record.body:
        return []
    import msgpack

    payload = msgpack.unpackb(record.body, raw=False, strict_map_key=False)
    if record.path == "/v0.4/traces":
        return payload
    strings, traces = payload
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


def all_traces(records: List[Record]) -> List[List[Dict]]:
    traces = []
    for record in records:
        if record.is_trace_request:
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
    for line in record.body.decode("utf-8", "replace").splitlines():
        if not line or line.startswith(("_e{", "_sc|")):
            continue
        name_value, _, rest = line.partition("|")
        name, _, values = name_value.partition(":")
        parts = rest.split("|")
        tags: List[str] = []
        for part in parts[1:]:
            if part.startswith("#"):
                tags = part[1:].split(",")
        for value in values.split(":"):
            metrics.append(
                Metric(name=name, value=float(value), type=parts[0], tags=tags)
            )
    return metrics


def all_metrics(records: List[Record]) -> List[Metric]:
    metrics = []
    for record in records:
        if record.kind == "dogstatsd":
            metrics.extend(decode_dogstatsd(record))
    return metrics


def decode_meta_struct(span: Dict, key: str):
    """A span's meta_struct entry (v0.4 traces only), decoded from msgpack,
    or None if the span has none."""
    raw = (span.get("meta_struct") or {}).get(key)
    if raw is None:
        return None
    import msgpack

    return msgpack.unpackb(raw, raw=False, strict_map_key=False)
