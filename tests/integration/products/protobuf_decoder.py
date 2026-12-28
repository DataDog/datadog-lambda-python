"""A minimal protobuf decoder, for the payloads the product tests read: profiles
(profiles.py) and Data Streams Monitoring latencies (dsm_events.py)."""

from __future__ import annotations

from typing import Iterator, Tuple


def varint(data: bytes, i: int) -> Tuple[int, int]:
    """The varint at index i, and the index after it."""
    result = shift = 0
    while True:
        byte = data[i]
        i += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return result, i


def fields(data: bytes) -> Iterator[Tuple[int, object]]:
    """(field number, value) for each field of a protobuf message: an int for
    varints, bytes for length-delimited fields."""
    i = 0
    while i < len(data):
        key, i = varint(data, i)
        number, wire_type = key >> 3, key & 7
        if wire_type == 0:
            value, i = varint(data, i)
        elif wire_type == 2:
            length, i = varint(data, i)
            value, i = data[i : i + length], i + length
        elif wire_type == 1:
            value, i = data[i : i + 8], i + 8
        elif wire_type == 5:
            value, i = data[i : i + 4], i + 4
        else:
            raise ValueError("unsupported protobuf wire type %d" % wire_type)
        yield number, value
