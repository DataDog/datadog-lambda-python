"""Fixtures for the product integration tests.

These tests run after scripts/run_integration_tests.sh has deployed the stack.
They invoke the functions that run with the fake agent layer
(tests/integration/fake_agent) and check what the library sent to it.

Environment:
  INTEGRATION_STAGE        serverless stage (the run ID) of the deployed stack
  INTEGRATION_RUNTIME_KEY  runtime key used in function names, e.g. python313
  INTEGRATION_REGION       default eu-west-1
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List

import pytest

import agent_log
import aws

INPUT_EVENTS_DIR = Path(__file__).resolve().parent.parent / "input_events"
EVENT_NAMES = sorted(p.stem for p in INPUT_EVENTS_DIR.glob("*.json"))
LOGS_TIMEOUT_S = 120
# Sent after the test invocations; see run_function.
DRAIN_EVENT = {"fake_agent_drain": True}


def load_event(name: str):
    return json.loads((INPUT_EVENTS_DIR / (name + ".json")).read_text())


@dataclass
class Settings:
    stage: str
    runtime_key: str
    region: str

    def function_name(self, key: str) -> str:
        """Must match the function names in serverless.yml."""
        return "integration-tests-python-%s-%s_%s" % (
            self.stage,
            key,
            self.runtime_key,
        )


@pytest.fixture(scope="session")
def settings() -> Settings:
    try:
        return Settings(
            stage=os.environ["INTEGRATION_STAGE"],
            runtime_key=os.environ["INTEGRATION_RUNTIME_KEY"],
            region=os.environ.get("INTEGRATION_REGION") or "eu-west-1",
        )
    except KeyError as e:
        pytest.exit(
            "Set %s; these tests are run by scripts/run_integration_tests.sh" % e,
            returncode=2,
        )


@dataclass
class FunctionRun:
    function_name: str
    invocations: Dict[str, aws.Invocation]  # by event name
    log_lines: List[str]
    records: List[agent_log.Record]


def run_function(
    settings: Settings,
    key: str,
    event_names: List[str],
    ready: Callable[[List[agent_log.Record], Dict[str, aws.Invocation]], bool],
) -> FunctionRun:
    """Invoke a fake agent function once per event, then wait until its logs
    hold a REPORT line for every invocation and `ready(records, invocations)`
    is true.

    The fake agent prints HTTP requests before it answers them, but it reads
    DogStatsD datagrams in a background thread, which Lambda may freeze before
    it prints the last ones. A final drain invocation thaws it."""
    function_name = settings.function_name(key)
    invocations = {}
    for name in event_names:
        inv = aws.invoke(settings.region, function_name, load_event(name))
        assert inv.function_error is None, "%s with %s failed: %r" % (
            function_name,
            name,
            inv.response,
        )
        invocations[name] = inv
    aws.invoke(settings.region, function_name, DRAIN_EVENT)

    state = {"lines": [], "records": [], "reported": False}

    def check():
        lines = aws.read_log_lines(settings.region, function_name)
        records = agent_log.parse_records(lines)
        reported = all(
            any("REPORT RequestId: " + inv.request_id in line for line in lines)
            for inv in invocations.values()
        )
        state.update(lines=lines, records=records, reported=reported)
        return reported and ready(records, invocations)

    if not aws.poll(check, LOGS_TIMEOUT_S):
        seen = sorted({"%s %s" % (r.kind, r.path) for r in state["records"]})
        pytest.fail(
            "Timed out after %ss waiting for %s "
            "(log_lines=%d, reported=%s, fake agent records seen=%r)"
            % (
                LOGS_TIMEOUT_S,
                function_name,
                len(state["lines"]),
                state["reported"],
                seen,
            )
        )
    return FunctionRun(
        function_name=function_name,
        invocations=invocations,
        log_lines=state["lines"],
        records=state["records"],
    )
