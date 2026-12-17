"""Offline tests for the profile decoder in profiles.py."""

from __future__ import annotations

import json

import pytest
import zstandard

import agent_log
import profiles

BOUNDARY = "test-boundary"


def _varint(n):
    out = b""
    while True:
        byte, n = n & 0x7F, n >> 7
        if n:
            out += bytes([byte | 0x80])
        else:
            return out + bytes([byte])


def _field(number, value):
    """A protobuf field: varint for ints, length-delimited for bytes."""
    if isinstance(value, int):
        return _varint(number << 3) + _varint(value)
    return _varint(number << 3 | 2) + _varint(len(value)) + value


def _packed(numbers):
    return b"".join(_varint(n) for n in numbers)


def _pprof():
    strings = ["", "cpu-time", "nanoseconds", "wall-time", "handler", "work"]
    profile = b"".join(
        [
            _field(1, _field(1, 1) + _field(2, 2)),  # sample type cpu-time
            _field(1, _field(1, 3) + _field(2, 2)),  # sample type wall-time
            # Sample: stack work <- handler, cpu-time 5, wall-time 7
            _field(2, _field(1, _packed([2, 1])) + _field(2, _packed([5, 7]))),
            _field(4, _field(1, 1) + _field(4, _field(1, 10))),  # location 1
            _field(4, _field(1, 2) + _field(4, _field(1, 11))),  # location 2
            _field(5, _field(1, 10) + _field(2, 4)),  # function 10: handler
            _field(5, _field(1, 11) + _field(2, 5)),  # function 11: work
        ]
        + [_field(6, s.encode()) for s in strings]
    )
    return zstandard.ZstdCompressor().compress(profile)


def _part(name, data, content_type):
    return (
        b"--" + BOUNDARY.encode() + b"\r\n"
        b'Content-Disposition: form-data; name="' + name.encode() + b'"; '
        b'filename="' + name.encode() + b'"\r\n'
        b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + data + b"\r\n"
    )


def _upload_record():
    event = {
        "attachments": ["profile.pprof"],
        "family": "python",
        "tags_profiler": "service:svc,env:test,functionname:fn",
    }
    body = (
        _part("event", json.dumps(event).encode(), "application/json")
        + _part("profile.pprof", _pprof(), "application/octet-stream")
        + b"--"
        + BOUNDARY.encode()
        + b"--\r\n"
    )
    headers = {"content-type": "multipart/form-data; boundary=" + BOUNDARY}
    fields = {"method": "POST", "path": profiles.PROFILE_PATH, "headers": headers}
    return agent_log.Record(kind="http", fields=fields, body=body)


def test_decode_profile():
    [profile] = profiles.all_profiles([_upload_record()])
    assert profile.event["family"] == "python"
    assert profile.tags == {"service": "svc", "env": "test", "functionname": "fn"}
    assert profile.sample_types == ["cpu-time", "wall-time"]
    assert profile.samples == [
        profiles.Sample(
            stack=["work", "handler"], values={"cpu-time": 5, "wall-time": 7}
        )
    ]


def test_other_records_ignored():
    trace = agent_log.Record(kind="http", fields={"path": "/v0.4/traces"})
    assert profiles.all_profiles([trace]) == []


def test_cut_off_upload_fails_clearly():
    record = _upload_record()
    record.fields["truncated"] = True
    with pytest.raises(ValueError, match="cut off"):
        profiles.decode_profile(record)
