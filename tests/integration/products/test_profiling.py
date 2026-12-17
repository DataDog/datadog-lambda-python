"""Profiling with the Datadog Extension present (here the fake agent).

With DD_PROFILING_ENABLED, the library starts ddtrace's profiler on a new
sandbox. In Lambda the profiler uploads a profile once the function has run
for 60 seconds, so the test invokes profiling.py once for 70 seconds and
checks the profile it uploads to the agent during that invocation: its tags,
and that it holds samples of the handler's CPU work."""

from __future__ import annotations

import pytest

import profiles
from conftest import run_function

FUNCTION_KEY = "profiling"
INVOCATION_SECONDS = 70
# The function in profiling.py that the handler spends its CPU time in
HANDLER_FUNCTION = "profiled_cpu_work"


@pytest.fixture(scope="module")
def run(settings):
    def ready(records, invocations):
        # Decoding happens in the profile fixture, so a bad upload fails there.
        return any(profiles.is_profile_upload(r) for r in records)

    events = {"profiled": {"seconds": INVOCATION_SECONDS}}
    return run_function(settings, FUNCTION_KEY, events, ready)


@pytest.fixture(scope="module")
def profile(run):
    # One upload: the invocation ends about 10 seconds after the first.
    [profile] = profiles.all_profiles(run.records)
    return profile


def test_profile_tags(run, profile):
    tags = profile.tags
    assert tags.get("service") == "integration-tests-python", tags
    assert tags.get("env") == "integration-tests", tags
    assert tags.get("functionname") == run.function_name, tags
    assert tags.get("language") == "python", tags
    assert tags.get("profiler_version"), tags
    assert profile.event.get("family") == "python"


def test_profile_attached(profile):
    assert "profile.pprof" in profile.event.get("attachments", [])
    assert profile.attachments.get("profile.pprof")


def test_handler_cpu_time_sampled(profile):
    assert {"cpu-time", "wall-time"} <= set(profile.sample_types)
    handler_samples = [s for s in profile.samples if HANDLER_FUNCTION in s.stack]
    assert handler_samples, "no samples of %s" % HANDLER_FUNCTION
    assert sum(s.values.get("cpu-time", 0) for s in handler_samples) > 0
    assert sum(s.values.get("wall-time", 0) for s in handler_samples) > 0


def test_no_errors_logged(run):
    assert not [line for line in run.log_lines if "[ERROR]" in line]
