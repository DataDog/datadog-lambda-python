"""Session fixtures: deploy the stack once, run the baseline invocations once.

Environment:
  PYTHON_VERSION, ARCH, and one of DD_API_KEY or DD_API_KEY_SECRET_ARN   required
  DD_EXTENSION_LAYER_VERSION         Datadog Extension layer version number (default:
                                     the pinned version in harness/settings.py) or "none"
                                     (no extension tests)
  INTEGRATION_STACK_NAME             reuse a deployed stack (it is kept afterwards)
  KEEP_STACK=true                    don't delete the stack at the end
  INTEGRATION_REGION                 default eu-west-1
"""

from __future__ import annotations

import json
import secrets
from typing import Dict, Tuple

import pytest

from .harness import aws
from .harness import settings as settings_mod

from .harness.settings import BASELINE_FUNCTIONS, EVENT_NAMES, INPUT_EVENTS_DIR

CASES = [(fn, ev) for fn in BASELINE_FUNCTIONS for ev in EVENT_NAMES]


def load_event(name: str):
    return json.loads((INPUT_EVENTS_DIR / (name + ".json")).read_text())


@pytest.fixture(scope="session")
def run_settings() -> settings_mod.Settings:
    return settings_mod.load()


@pytest.fixture(scope="session")
def stack(request, run_settings) -> Dict[str, str]:
    """Deploy the stack and return its outputs."""
    s = run_settings
    if not s.existing_stack:
        # Stream deploy output (pip, sam) live instead of capturing it.
        capture = request.config.pluginmanager.getplugin("capturemanager")
        with capture.global_and_fixture_disabled():
            print("\nIntegration test stack: %s" % s.stack_name, flush=True)
            try:
                aws.deploy(s, mock_intake_api_key=secrets.token_hex(16))
            except Exception as e:
                # Report the deploy error first: a failing cleanup must not hide it.
                print("Deploying %s failed: %s" % (s.stack_name, e), flush=True)
                if not s.keep_stack:
                    try:
                        aws.delete(s)
                    except Exception as cleanup_error:
                        print(
                            "Deleting %s also failed, delete it manually: %s"
                            % (s.stack_name, cleanup_error),
                            flush=True,
                        )
                # Every test needs the stack; stop with one error, not one per test.
                pytest.exit("Deploying %s failed: %s" % (s.stack_name, e), returncode=1)
    try:
        yield aws.stack_outputs(s)
    finally:
        if not s.keep_stack:
            aws.delete(s)


@pytest.fixture(scope="session")
def baseline_invocations(run_settings, stack) -> Dict[Tuple[str, str], aws.Invocation]:
    """Invoke each baseline function once per input event, in sorted order,
    and attach the parsed logs. Keyed by (function key, event name)."""
    results: Dict[Tuple[str, str], aws.Invocation] = {}
    for key, output in BASELINE_FUNCTIONS.items():
        function_name = stack[output]
        if run_settings.existing_stack:
            # A reused stack may be warm; the first invocation must be a cold start.
            aws.force_cold_start(run_settings.region, function_name)
        invocations = [
            aws.invoke(run_settings.region, function_name, load_event(name))
            for name in EVENT_NAMES
        ]
        logs = aws.wait_for_logs(
            run_settings.region, function_name, [i.request_id for i in invocations]
        )
        for name, inv in zip(EVENT_NAMES, invocations):
            inv.logs = logs[inv.request_id]
            results[(key, name)] = inv
    return results


@pytest.fixture(params=CASES, ids=["%s-%s" % c for c in CASES])
def case(request, baseline_invocations):
    """(function key, event name, Invocation), once per baseline function and event."""
    fn, event_name = request.param
    return fn, event_name, baseline_invocations[(fn, event_name)]


@pytest.fixture(scope="session")
def extension_function(run_settings, stack) -> str:
    if "ExtensionFunctionName" not in stack:
        pytest.fail(
            "Stack has no extension function (DD_EXTENSION_LAYER_VERSION=none); "
            'deselect these tests with -m "not extension"'
        )
    return stack["ExtensionFunctionName"]
