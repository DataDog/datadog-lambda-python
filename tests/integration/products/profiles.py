"""Decode the profiles the profiler uploads to the agent
(POST /profiling/v1/input), as recorded by the fake agent.

An upload is a multipart form: an "event" part (JSON with the profile's tags
and attachment names) and one part per attachment, including profile.pprof
(a pprof protobuf, zstd-compressed). The pprof is read with a minimal protobuf
decoder that keeps only what the tests check: sample types, and each sample's
values and stack of function names.
"""

from __future__ import annotations

import email
import json
from dataclasses import dataclass
from typing import Dict, Iterator, List, Tuple

PROFILE_PATH = "/profiling/v1/input"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


@dataclass
class Sample:
    stack: List[str]  # function names, innermost first
    values: Dict[str, int]  # by sample type, e.g. "cpu-time"


@dataclass
class Profile:
    event: Dict
    tags: Dict[str, str]
    attachments: Dict[str, bytes]
    sample_types: List[str]
    samples: List[Sample]


def decode_profile(record) -> Profile:
    """Decode a fake agent record of a profile upload."""
    if record.fields.get("truncated"):
        raise ValueError(
            "profile upload was cut off after %d bytes (client closed the "
            "connection)" % len(record.body)
        )
    content_type = record.fields["headers"]["content-type"]
    message = email.message_from_bytes(
        b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + record.body
    )
    parts = {}
    for part in message.walk():
        if not part.is_multipart():
            name = part.get_param("name", header="content-disposition")
            parts[name] = part.get_payload(decode=True)
    event = json.loads(parts.pop("event"))
    tags = dict(
        tag.split(":", 1) for tag in event.get("tags_profiler", "").split(",") if tag
    )
    attachments = {name: _decompress(data) for name, data in parts.items()}
    sample_types, samples = _decode_pprof(attachments.get("profile.pprof", b""))
    return Profile(event, tags, attachments, sample_types, samples)


def is_profile_upload(record) -> bool:
    return record.is_accepted_request and record.path == PROFILE_PATH


def all_profiles(records) -> List[Profile]:
    return [decode_profile(r) for r in records if is_profile_upload(r)]


def _decompress(data: bytes) -> bytes:
    if not data.startswith(_ZSTD_MAGIC):
        return data
    import zstandard

    return zstandard.ZstdDecompressor().decompressobj().decompress(data)


def _varint(data: bytes, i: int) -> Tuple[int, int]:
    result = shift = 0
    while True:
        byte = data[i]
        i += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return result, i


def _fields(data: bytes) -> Iterator[Tuple[int, object]]:
    """(field number, value) for each field of a protobuf message: an int for
    varints, bytes for length-delimited fields."""
    i = 0
    while i < len(data):
        key, i = _varint(data, i)
        number, wire_type = key >> 3, key & 7
        if wire_type == 0:
            value, i = _varint(data, i)
        elif wire_type == 2:
            length, i = _varint(data, i)
            value, i = data[i : i + length], i + length
        elif wire_type == 1:
            value, i = data[i : i + 8], i + 8
        elif wire_type == 5:
            value, i = data[i : i + 4], i + 4
        else:
            raise ValueError("unsupported protobuf wire type %d" % wire_type)
        yield number, value


def _ints(value) -> List[int]:
    """A repeated integer field: packed (bytes) or one unpacked value."""
    if isinstance(value, int):
        return [value]
    out, i = [], 0
    while i < len(value):
        n, i = _varint(value, i)
        out.append(n)
    return out


def _decode_pprof(data: bytes) -> Tuple[List[str], List[Sample]]:
    # Field numbers from pprof's profile.proto
    profile: Dict[int, list] = {}
    for number, value in _fields(data):
        profile.setdefault(number, []).append(value)
    strings = [s.decode("utf-8", "replace") for s in profile.get(6, [])]

    sample_types = []
    for value_type in profile.get(1, []):
        fields = dict(_fields(value_type))
        sample_types.append(strings[fields.get(1, 0)])

    functions = {}
    for function in profile.get(5, []):
        fields = dict(_fields(function))
        functions[fields.get(1, 0)] = strings[fields.get(2, 0)]

    locations = {}
    for location in profile.get(4, []):
        location_id, names = 0, []
        for number, value in _fields(location):
            if number == 1:
                location_id = value
            elif number == 4:  # Line: inlined functions, innermost first
                function_id = dict(_fields(value)).get(1, 0)
                names.append(functions.get(function_id, ""))
        locations[location_id] = names

    samples = []
    for sample in profile.get(2, []):
        location_ids, values = [], []
        for number, value in _fields(sample):
            if number == 1:
                location_ids += _ints(value)
            elif number == 2:
                values += _ints(value)
        stack = [name for lid in location_ids for name in locations.get(lid, [])]
        samples.append(Sample(stack, dict(zip(sample_types, values))))
    return sample_types, samples
