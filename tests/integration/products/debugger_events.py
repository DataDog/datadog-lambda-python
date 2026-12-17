"""Read back the snapshots Exception Replay uploaded to the fake agent.

ddtrace uploads them to the agent's debugger endpoint (/debugger/v2/input when
the agent lists it, as the extension does) as a JSON list of log events, each
holding one snapshot: one per stack frame of the exception it captured.
"""

from __future__ import annotations

import json
from typing import Dict, List

import agent_log

DEBUGGER_PATHS = (
    "/debugger/v1/input",
    "/debugger/v2/input",
    "/debugger/v1/diagnostics",
)


def debugger_requests(records: List[agent_log.Record]) -> List[agent_log.Record]:
    return [r for r in records if r.kind == "http" and r.path in DEBUGGER_PATHS]


def all_snapshot_events(records: List[agent_log.Record]) -> List[Dict]:
    """Log events that hold a snapshot, in upload order."""
    return [
        event
        for request in debugger_requests(records)
        for event in json.loads(request.body)
        if "snapshot" in event.get("debugger", {})
    ]


def frame_capture(event: Dict) -> Dict:
    """The captured arguments, locals and throwable of a snapshot's frame."""
    [capture] = event["debugger"]["snapshot"]["captures"]["lines"].values()
    return capture


def frame_function(event: Dict) -> str:
    return event["debugger"]["snapshot"]["stack"][0]["function"]


def captured_value(variables: Dict, name: str):
    """A captured str or int variable's value, as the repr ddtrace sends."""
    return variables[name]["value"]
