"""Read back what the fake agent (tests/integration/fake_agent) recorded.

The fake agent writes each request it receives to the function's logs as a
FAKE_AGENT_RECORD line. Kept free of AWS calls so it can be unit tested
offline (tests/test_integration_fake_agent.py).
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Dict, List

MARKER = "FAKE_AGENT_RECORD "
TRACE_PATHS = ("/v0.4/traces", "/v0.5/traces")


@dataclass
class Record:
    kind: str  # "http" or "lifecycle"
    fields: Dict = field(default_factory=dict)
    body: bytes = b""

    @property
    def path(self) -> str:
        return self.fields.get("path", "")

    @property
    def is_trace_request(self) -> bool:
        return self.kind == "http" and self.path in TRACE_PATHS


def parse_records(lines: List[str]) -> List[Record]:
    """Build records from log lines, ignoring unrelated lines."""
    records = []
    for line in lines:
        index = line.find(MARKER)
        if index < 0:
            continue
        fields = json.loads(line[index + len(MARKER) :])
        records.append(
            Record(
                kind=fields.pop("kind"),
                body=base64.b64decode(fields.pop("body_b64")),
                fields=fields,
            )
        )
    return records
