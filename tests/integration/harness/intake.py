"""Reassemble requests recorded by the mock intake extension (mock_intake/mock-intake).

Pure Python apart from the optional zstandard dependency, so it is unit tested
offline. Decoding payload formats (protobuf traces, series, sketches) is left
to the tests that need it.
"""

from __future__ import annotations

import base64
import gzip
import json
import zlib
from dataclasses import dataclass
from typing import Dict, List

MARKER = "MOCK_INTAKE_REQUEST "


@dataclass
class IntakeRequest:
    id: str
    method: str
    path: str
    query: str
    headers: Dict[str, str]
    raw_body: bytes

    @property
    def normalized_path(self) -> str:
        # Function URLs end in "/", so "<url>/api/v0.2/traces" arrives as "//api/...".
        return "/" + self.path.lstrip("/")

    @property
    def body(self) -> bytes:
        """The body with any Content-Encoding removed."""
        return decompress(self.raw_body, self.headers.get("content-encoding", ""))

    def json(self):
        return json.loads(self.body)


def _zstd_decompress(data: bytes) -> bytes:
    try:
        from compression import zstd  # Python 3.14+

        return zstd.decompress(data)
    except ImportError:
        pass
    import zstandard

    return zstandard.ZstdDecompressor().decompressobj().decompress(data)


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
        return _zstd_decompress(data)
    raise ValueError("unsupported Content-Encoding %r" % encoding)


def parse_requests(lines: List[str]) -> List[IntakeRequest]:
    """Build requests from mock intake log lines. Ignores unrelated lines and
    drops requests whose chunks are not all present yet."""
    parts: Dict[str, Dict] = {}
    order: List[str] = []
    for line in lines:
        index = line.find(MARKER)
        if index < 0:
            continue
        record = json.loads(line[index + len(MARKER) :])
        entry = parts.get(record["id"])
        if entry is None:
            entry = parts[record["id"]] = {"record": record, "chunks": {}}
            order.append(record["id"])
        entry["chunks"][record["chunk"]] = record["body_b64"]

    requests = []
    for request_id in order:
        entry = parts[request_id]
        record = entry["record"]
        if len(entry["chunks"]) != record["chunks"]:
            continue
        body_b64 = "".join(entry["chunks"][i] for i in range(record["chunks"]))
        requests.append(
            IntakeRequest(
                id=request_id,
                method=record.get("method") or "",
                path=record.get("path") or "",
                query=record.get("query") or "",
                headers=record.get("headers") or {},
                raw_body=base64.b64decode(body_b64),
            )
        )
    return requests
