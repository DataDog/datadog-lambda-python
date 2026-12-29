"""Fixtures for the product integration tests.

These tests run after scripts/run_integration_tests.sh has deployed the stack.
They invoke the functions that run with the fake agent layer
(tests/integration/fake_agent) and check what the library sent to it.

Environment:
  INTEGRATION_STAGE        serverless stage (the run ID) of the deployed stack
  INTEGRATION_RUNTIME_KEY  runtime key used in function names, e.g. python313
  INTEGRATION_REGION       default eu-west-1
  INTEGRATION_LAYER        path of the deployed layer's zip file, for the tests
                           that depend on the build of ddtrace in it
"""

from __future__ import annotations

import json
import os
import re
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import AbstractSet, Any, Callable, Dict, List, Mapping, Optional, Tuple

import pytest

import agent_log
import aws

INPUT_EVENTS_DIR = Path(__file__).resolve().parent.parent / "input_events"
# The unit tests' event samples, for trigger types input_events/ lacks
EVENT_SAMPLES_DIR = Path(__file__).resolve().parents[2] / "event_samples"
EVENT_NAMES = sorted(p.stem for p in INPUT_EVENTS_DIR.glob("*.json"))
LOGS_TIMEOUT_S = 120
LOG_CLOCK_SKEW_S = 10


def load_event(name: str):
    return json.loads((INPUT_EVENTS_DIR / (name + ".json")).read_text())


def load_event_sample(name: str):
    return json.loads((EVENT_SAMPLES_DIR / (name + ".json")).read_text())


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

    def ddtrace_build(self) -> Tuple[str, Tuple[int, int]]:
        """The name, and major and minor version, of the ddtrace package in the
        deployed layer. The name is "ddtrace", or "ddtrace_serverless" for
        dd-trace-py's builds for Lambda, which leave out some products. The layer
        can be built with one of those, or with an older version
        (scripts/build_layers.sh)."""
        with zipfile.ZipFile(os.environ["INTEGRATION_LAYER"]) as layer:
            [build] = {
                match.groups()
                for name in layer.namelist()
                for match in [
                    re.search(
                        r"/(ddtrace(?:_serverless)?)-(\d+)\.(\d+)[^/]*\.dist-info/",
                        name,
                    )
                ]
                if match
            }
        name, major, minor = build
        return name, (int(major), int(minor))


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
    invocations: Dict[str, aws.Invocation]  # by event label
    log_lines: List[str]
    records: List[agent_log.Record]


def _seen(records: List[agent_log.Record]) -> List[str]:
    """The kinds and paths of the records, for timeout messages."""
    return sorted(
        {
            "%s %s%s"
            % (r.kind, r.path, " (404)" if r.fields.get("status") == 404 else "")
            for r in records
        }
    )


def run_function(
    settings: Settings,
    key: str,
    events: Dict[str, Any],
    ready: Callable[[List[agent_log.Record], Dict[str, aws.Invocation]], bool],
    expected_errors: Optional[Mapping[str, str]] = None,
    wait_after: Optional[Mapping[str, Callable[[List[agent_log.Record]], bool]]] = None,
    missing: Optional[
        Callable[[List[agent_log.Record], Dict[str, aws.Invocation]], Any]
    ] = None,
    expected_timeouts: AbstractSet[str] = frozenset(),
) -> FunctionRun:
    """Invoke a fake agent function once per event (by label), then wait until
    its logs hold a REPORT line for every invocation and
    `ready(records, invocations)` is true. Invocations must succeed, except
    those labelled in expected_errors, which must fail with the error type it
    maps them to, and in expected_timeouts, which Lambda must stop at the
    function's timeout. After invoking an event
    labelled in wait_after, wait until `wait_after[label](records)` is true
    before invoking the next: what it checks for must arrive before Lambda
    freezes the sandbox. If `ready` never becomes true, the failure message
    includes `missing(records, invocations)`: what hasn't arrived."""
    expected_errors = expected_errors or {}
    wait_after = wait_after or {}
    unknown = (set(expected_errors) | set(wait_after) | set(expected_timeouts)) - set(
        events
    )
    assert not unknown, "labels not in events: %r" % (sorted(unknown),)
    function_name = settings.function_name(key)
    # Only read logs from this run, with a margin for clock skew.
    start_ms = int((time.time() - LOG_CLOCK_SKEW_S) * 1000)
    invocations = {}
    for label, event in events.items():
        inv = aws.invoke(settings.region, function_name, event)
        if label in expected_errors:
            error_type = (
                inv.response.get("errorType")
                if inv.function_error and isinstance(inv.response, dict)
                else None
            )
            assert (
                error_type == expected_errors[label]
            ), "%s with %s didn't fail with %s: %r" % (
                function_name,
                label,
                expected_errors[label],
                inv.response,
            )
        elif label in expected_timeouts:
            message = (
                inv.response.get("errorMessage")
                if inv.function_error and isinstance(inv.response, dict)
                else None
            )
            assert "Task timed out after" in (
                message or ""
            ), "%s with %s didn't time out: %r" % (function_name, label, inv.response)
        else:
            assert inv.function_error is None, "%s with %s failed: %r" % (
                function_name,
                label,
                inv.response,
            )
        invocations[label] = inv
        if label in wait_after:
            seen = []

            def arrived():
                lines = aws.read_log_lines(settings.region, function_name, start_ms)
                seen[:] = agent_log.parse_records(lines)
                return wait_after[label](seen)

            if not aws.poll(arrived, LOGS_TIMEOUT_S):
                pytest.fail(
                    "Timed out after %ss waiting for what %s with %s sent, "
                    "before invoking it again (fake agent records seen=%r)"
                    % (LOGS_TIMEOUT_S, function_name, label, _seen(seen))
                )

    state = {"lines": [], "records": [], "reported": False}

    def check():
        lines = aws.read_log_lines(settings.region, function_name, start_ms)
        records = agent_log.parse_records(lines)
        reported = all(
            any("REPORT RequestId: " + inv.request_id in line for line in lines)
            for inv in invocations.values()
        )
        state.update(lines=lines, records=records, reported=reported)
        return reported and ready(records, invocations)

    if not aws.poll(check, LOGS_TIMEOUT_S):
        pytest.fail(
            "Timed out after %ss waiting for %s "
            "(log_lines=%d, reported=%s, fake agent records seen=%r%s)"
            % (
                LOGS_TIMEOUT_S,
                function_name,
                len(state["lines"]),
                state["reported"],
                _seen(state["records"]),
                (
                    ", missing=%r" % (missing(state["records"], invocations),)
                    if missing
                    else ""
                ),
            )
        )
    return FunctionRun(
        function_name=function_name,
        invocations=invocations,
        log_lines=state["lines"],
        records=state["records"],
    )
