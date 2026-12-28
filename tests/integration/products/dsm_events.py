"""Read back the Data Streams Monitoring checkpoints the library sent to the
fake agent, and encode and decode the pathway context messages carry.

ddtrace aggregates checkpoints into time buckets and posts them to the agent's
/v0.1/pipeline_stats as gzipped msgpack. A checkpoint is identified by its edge
tags, its hash, and the hash of the checkpoint before it in the pathway. Its
latencies are DDSketches, encoded as protobuf.
"""

from __future__ import annotations

import base64
import gzip
import struct
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Tuple

import agent_log
import protobuf_decoder

PIPELINE_STATS_PATH = "/v0.1/pipeline_stats"
# The key of the pathway context in a message's "_datadog" carrier
PATHWAY_KEY = "dd-pathway-ctx-base64"


@dataclass(frozen=True)
class Checkpoint:
    tags: FrozenSet[str]
    hash: int
    parent_hash: int  # 0 at the start of a pathway
    # Seconds since the pathway started and since the checkpoint before, each
    # with one value per message
    pathway_latency: Tuple[float, ...]
    edge_latency: Tuple[float, ...]


def stats_requests(records: List[agent_log.Record]) -> List[agent_log.Record]:
    """Pipeline stats requests, without retries. ddtrace resends the same bytes
    when it gets no response in time, for example because Lambda froze the
    sandbox after the fake agent recorded the request."""
    requests = {}
    for r in records:
        if r.is_accepted_request and r.path == PIPELINE_STATS_PATH:
            requests.setdefault(r.body, r)
    return list(requests.values())


def decode_stats(record: agent_log.Record) -> Dict:
    if record.fields.get("truncated"):
        raise ValueError(
            "pipeline stats request was cut off after %d bytes (client closed "
            "the connection)" % len(record.body)
        )
    import msgpack

    return msgpack.unpackb(gzip.decompress(record.body), raw=False)


def sketch_values(data: bytes) -> Tuple[float, ...]:
    """The values added to a DDSketch, smallest first, to within about 2%."""
    # Field numbers from DDSketch.proto
    sketch = dict(protobuf_decoder.fields(data))
    if sketch.get(3):
        raise ValueError("negative DDSketch values are not supported")
    mapping = dict(protobuf_decoder.fields(sketch[1]))
    [gamma] = struct.unpack("<d", mapping[1])
    [index_offset] = struct.unpack("<d", mapping.get(2, bytes(8)))
    store = dict(protobuf_decoder.fields(sketch.get(2, b"")))
    if 1 in store:
        raise ValueError("sparse DDSketch bins are not supported")
    [zeros] = struct.unpack("<d", sketch.get(4, bytes(8)))
    counts = [count for (count,) in struct.iter_unpack("<d", store.get(2, b""))]
    first_index = store.get(3, 0)
    first_index = (first_index >> 1) ^ -(first_index & 1)  # zigzag
    values = [0.0] * int(zeros)
    for index, count in enumerate(counts, first_index):
        values += [gamma ** (index - index_offset + 0.5)] * int(count)
    return tuple(values)


def all_checkpoints(records: List[agent_log.Record]) -> List[Checkpoint]:
    return [
        Checkpoint(
            tags=frozenset(point["EdgeTags"]),
            hash=point["Hash"],
            parent_hash=point["ParentHash"],
            pathway_latency=sketch_values(point["PathwayLatency"]),
            edge_latency=sketch_values(point["EdgeLatency"]),
        )
        for request in stats_requests(records)
        for bucket in decode_stats(request)["Stats"]
        for point in bucket["Stats"]
    ]


def _varint(value: int) -> bytes:
    """A non-negative integer as a zigzag varint."""
    value <<= 1
    out = b""
    while value >= 0x80:
        out += bytes([value & 0x7F | 0x80])
        value >>= 7
    return out + bytes([value])


def encode_pathway(pathway_hash: int, start_ms: int, edge_start_ms: int) -> str:
    """The pathway context an upstream producer whose checkpoint has this hash
    puts in its messages: the hash, then the start times of the pathway and of
    the edge."""
    return base64.b64encode(
        struct.pack("<Q", pathway_hash) + _varint(start_ms) + _varint(edge_start_ms)
    ).decode()


def decode_pathway(context: str) -> Tuple[int, int, int]:
    """The hash, pathway start and edge start (in ms) in a pathway context."""
    data = base64.b64decode(context, validate=True)
    [pathway_hash] = struct.unpack("<Q", data[:8])
    times = []
    i = 8
    while i < len(data):
        value, i = protobuf_decoder.varint(data, i)
        times.append((value >> 1) ^ -(value & 1))  # zigzag
    if len(times) != 2:
        raise ValueError("expected 2 times in the pathway context, got %r" % (times,))
    start_ms, edge_start_ms = times
    return pathway_hash, start_ms, edge_start_ms
