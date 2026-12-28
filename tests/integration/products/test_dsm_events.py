"""Offline tests for the Data Streams Monitoring decoder in dsm_events.py."""

from __future__ import annotations

import base64
import gzip

import msgpack
import pytest

import agent_log
import dsm_events

# What ddtrace's DDSketch encodes after adding 0, and after adding 86400
ZERO_SKETCH = bytes.fromhex(
    "0a1209000000000040f03f110000000000ea944012001a0021000000000000f03f"
)
DAY_SKETCH = bytes.fromhex(
    "0a1209000000000040f03f110000000000ea9440" "120d1208000000000000f03f18ae201a00"
)
POINT = {
    "EdgeTags": ["direction:in", "type:sqs"],
    "Hash": 2**64 - 1,
    "ParentHash": 7,
    "PathwayLatency": DAY_SKETCH,
    "EdgeLatency": ZERO_SKETCH,
}
CHECKPOINT = dsm_events.Checkpoint(
    tags=frozenset({"direction:in", "type:sqs"}),
    hash=2**64 - 1,
    parent_hash=7,
    pathway_latency=dsm_events.sketch_values(DAY_SKETCH),
    edge_latency=(0.0,),
)


def _stats_request(*buckets, **fields):
    payload = {"Service": "svc", "Stats": [{"Stats": points} for points in buckets]}
    return agent_log.Record(
        kind="http",
        fields=dict(fields, path=dsm_events.PIPELINE_STATS_PATH),
        body=gzip.compress(msgpack.packb(payload), mtime=0),
    )


def test_checkpoints_from_every_bucket():
    other = dict(POINT, Hash=8)
    trace = agent_log.Record(kind="http", fields={"path": "/v0.4/traces"})
    record = _stats_request([POINT], [other])
    assert [c.hash for c in dsm_events.all_checkpoints([trace, record])] == [
        CHECKPOINT.hash,
        8,
    ]
    assert dsm_events.all_checkpoints([record])[0] == CHECKPOINT


def test_retried_request_counted_once():
    records = [_stats_request([POINT]), _stats_request([POINT])]
    assert dsm_events.all_checkpoints(records) == [CHECKPOINT]


def test_rejected_request_ignored():
    assert dsm_events.all_checkpoints([_stats_request([POINT], status=404)]) == []


def test_cut_off_request_fails_clearly():
    with pytest.raises(ValueError, match="cut off"):
        dsm_events.all_checkpoints([_stats_request([POINT], truncated=True)])


def test_sketch_values():
    assert dsm_events.sketch_values(ZERO_SKETCH) == (0.0,)
    [value] = dsm_events.sketch_values(DAY_SKETCH)
    assert value == pytest.approx(86400, rel=0.02)


def test_pathway_context():
    context = dsm_events.encode_pathway(2**64 - 2, 300, 1)
    # 300 is 600 as a zigzag, so the varint bytes d8 04; 1 is 2
    assert base64.b64decode(context) == b"\xfe" + b"\xff" * 7 + b"\xd8\x04\x02"
    assert dsm_events.decode_pathway(context) == (2**64 - 2, 300, 1)


def test_pathway_context_without_times_rejected():
    context = base64.b64encode(bytes(8)).decode()
    with pytest.raises(ValueError, match="expected 2 times"):
        dsm_events.decode_pathway(context)
