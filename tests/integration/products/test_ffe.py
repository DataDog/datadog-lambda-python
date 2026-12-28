"""Feature Flagging and Experimentation (FFE) with the Datadog Extension present
(here the fake agent).

The function has no DD_API_KEY, so the library makes ddtrace load the flags
through the extension, which has the key. The fake agent serves the flags in
fake_agent/flag_config.json. ffe.py sets the Datadog OpenFeature provider when
it loads, and evaluates the flags each event asks for. The tests check the
results, and the exposures and evaluation counts sent through the extension.

The wrapper doesn't flush these events at the end of an invocation: ddtrace's
background threads send exposures every second and evaluation counts every 10
seconds, when the sandbox isn't frozen. Each invocation runs for longer than
the interval of the events it is checked for, and they must reach the extension
before the next invocation. These tests don't check that the events of a
shorter invocation arrive.

On Python 3.8 and 3.9 the tests are skipped: they get ddtrace 3.x, which loads
flags only through Remote Configuration, which the library turns off."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Any, Dict, Optional

import pytest

import agent_log
import ffe_events
from conftest import run_function

FUNCTION_KEY = "ffe"
SERVICE = "integration-tests-python"
ENV = "integration-tests"
FAILURE_MESSAGE = "integration-ffe-failure"  # Raised by ffe.py
UNSUPPORTED_RUNTIMES = ("python38", "python39")

# How long invocations run. Longer than the 1 second between exposure flushes,
# and the 10 seconds between evaluation count flushes.
EXPOSURES_WAIT_S = 3
COUNTS_WAIT_S = 12


@dataclass(frozen=True)
class Case:
    """An evaluation of a flag in fake_agent/flag_config.json, and its result."""

    flag: str
    type: str
    default: Any
    value: Any
    variant: Optional[str]
    allocation: Optional[str]
    reason: str = "STATIC"
    error_code: Optional[str] = None
    attributes: Dict[str, str] = field(default_factory=dict)
    exposed: bool = True


CASES = {
    "boolean": Case("boolean-flag", "boolean", False, True, "on", "boolean-allocation"),
    "string": Case(
        "string-flag", "string", "default", "#0000ff", "blue", "string-allocation"
    ),
    "integer": Case("integer-flag", "integer", 1, 100, "large", "integer-allocation"),
    "float": Case("float-flag", "float", 1.5, 0.5, "half", "float-allocation"),
    "object": Case(
        "object-flag", "object", {}, {"retries": 3}, "settings", "object-allocation"
    ),
    "targeted": Case(
        "targeted-flag",
        "string",
        "default",
        "new",
        "treatment",
        "beta-users",
        reason="TARGETING_MATCH",
        attributes={"plan": "beta"},
    ),
    "not-targeted": Case(
        "targeted-flag",
        "string",
        "default",
        "old",
        "control",
        "everyone-else",
        attributes={"plan": "free"},
    ),
    # The flag's allocation has doLog false.
    "unlogged": Case(
        "unlogged-flag",
        "string",
        "default",
        "quiet",
        "quiet",
        "unlogged-allocation",
        exposed=False,
    ),
    # Evaluations that return the caller's default
    "wrong-type": Case(
        "string-flag",
        "boolean",
        False,
        False,
        None,
        None,
        reason="ERROR",
        error_code="TYPE_MISMATCH",
        exposed=False,
    ),
    "missing": Case(
        "missing-flag",
        "string",
        "default",
        "default",
        None,
        None,
        reason="ERROR",
        error_code="FLAG_NOT_FOUND",
        exposed=False,
    ),
}
EXPOSED = [name for name, case in CASES.items() if case.exposed]
# How many times the first invocation evaluates each case
REPEATS = 2


def _evaluation(name, subject):
    case = CASES[name]
    return {
        "flag": case.flag,
        "type": case.type,
        "default": case.default,
        "subject": subject,
        "attributes": case.attributes,
    }


# In the first invocation, each case is evaluated for a subject named after it.
# The others evaluate one flag, for a subject named after the invocation.
EVENTS = {
    "cold": {
        "evaluations": [_evaluation(name, name) for name in CASES] * REPEATS,
        "wait_s": COUNTS_WAIT_S,
    },
    "warm": {
        "evaluations": [_evaluation("boolean", "warm")],
        "wait_s": EXPOSURES_WAIT_S,
    },
    "error": {
        "evaluations": [_evaluation("boolean", "error")],
        "wait_s": EXPOSURES_WAIT_S,
        "fail": True,
    },
}


def _exposures_of(records, subject):
    return [
        e for e in ffe_events.all_exposures(records) if e["subject"]["id"] == subject
    ]


def _hashed(subject):
    """How evaluation counts identify a subject"""
    return "sha256_" + hashlib.sha256(subject.encode()).hexdigest()


def _counts_of(records, subject):
    return [
        e
        for e in ffe_events.all_evaluation_counts(records)
        if e.get("targeting_key") == _hashed(subject)
    ]


def _cold_delivered(records):
    return all(_exposures_of(records, name) for name in EXPOSED) and all(
        sum(e["evaluation_count"] for e in _counts_of(records, name)) >= REPEATS
        for name in CASES
    )


def _warm_delivered(records):
    return bool(_exposures_of(records, "warm"))


@pytest.fixture(scope="module")
def run(settings):
    if settings.runtime_key in UNSUPPORTED_RUNTIMES:
        pytest.skip("ddtrace 3.x can't load feature flags in Lambda")

    def ready(records, invocations):
        return (
            _cold_delivered(records)
            and _warm_delivered(records)
            and bool(_exposures_of(records, "error"))
        )

    return run_function(
        settings,
        FUNCTION_KEY,
        EVENTS,
        ready,
        expected_errors={"error": "ValueError"},
        wait_after={"cold": _cold_delivered, "warm": _warm_delivered},
    )


# Flags


def test_flags_loaded_through_extension(run):
    requests = ffe_events.requests_to(run.records, ffe_events.FLAG_CONFIG_PATH)
    assert requests
    for request in requests:
        assert request.fields["method"] == "GET"
        assert request.fields["headers"]["dd-client-library-language"] == "python"


@pytest.mark.parametrize("name", CASES)
def test_evaluation_result(run, name):
    case = CASES[name]
    results = run.invocations["cold"].response["results"]
    index = list(CASES).index(name)
    # The repeated evaluation has the same result.
    for result in results[index :: len(CASES)]:
        assert result == {
            "value": case.value,
            "variant": case.variant,
            "reason": case.reason,
            "error_code": case.error_code,
        }


# Exposures


def _assert_exposed_once(run, name, subject):
    case = CASES[name]
    [exposure] = _exposures_of(run.records, subject)
    # Decoded anew by each call, so changing it doesn't affect other tests
    assert exposure.pop("timestamp") > 0
    assert exposure == {
        "flag": {"key": case.flag},
        "variant": {"key": case.variant},
        "allocation": {"key": case.allocation},
        "subject": {"id": subject, "attributes": case.attributes},
    }


@pytest.mark.parametrize("name", EXPOSED)
def test_exposure_sent_once(run, name):
    # The flag is evaluated more than once for the subject.
    _assert_exposed_once(run, name, name)


def test_exposure_from_warm_invocation(run):
    _assert_exposed_once(run, "boolean", "warm")


def test_exposure_from_failed_invocation(run):
    _assert_exposed_once(run, "boolean", "error")


def test_no_other_exposures(run):
    # None for flags that don't log exposures, or evaluations that failed
    subjects = {e["subject"]["id"] for e in ffe_events.all_exposures(run.records)}
    assert subjects == set(EXPOSED) | {"warm", "error"}


# Evaluation counts


@pytest.mark.parametrize("name", CASES)
def test_evaluations_counted(run, name):
    case = CASES[name]
    counts = _counts_of(run.records, name)
    assert sum(e["evaluation_count"] for e in counts) == REPEATS
    # The subject's attributes aren't sent, and its ID only as a hash.
    expected = {"flag": {"key": case.flag}, "targeting_key": _hashed(name)}
    if case.error_code:
        expected["runtime_default_used"] = True
        expected["error"] = {"message": case.error_code}
    else:
        expected["variant"] = {"key": case.variant}
        expected["allocation"] = {"key": case.allocation}
    times = ("timestamp", "first_evaluation", "last_evaluation")
    for count in counts:
        assert (
            0
            < count["first_evaluation"]
            <= count["last_evaluation"]
            <= count["timestamp"]
        )
        rest = {
            k: v for k, v in count.items() if k not in times and k != "evaluation_count"
        }
        assert rest == expected


# Transport and logs


@pytest.mark.parametrize(
    "path", [ffe_events.EXPOSURES_PATH, ffe_events.EVALUATIONS_PATH]
)
def test_events_sent_through_evp_proxy(run, path):
    requests = ffe_events.requests_to(run.records, path)
    assert requests
    for request in requests:
        subdomain = request.fields["headers"][ffe_events.EVP_SUBDOMAIN_HEADER]
        assert subdomain == "event-platform-intake"
        context = agent_log.json_body(request)["context"]
        assert context == {"service": SERVICE, "env": ENV}


def test_no_unexpected_errors_logged(run):
    # Only the Lambda runtime's entry for the failing invocation's error, which
    # starts with its type and message, is expected.
    response = run.invocations["error"].response
    assert response["errorMessage"] == FAILURE_MESSAGE
    runtime_error = "[ERROR] %s: %s" % (response["errorType"], response["errorMessage"])
    errors = [
        line
        for line in run.log_lines
        if "[ERROR]" in line and not line.startswith(runtime_error)
    ]
    assert not errors
