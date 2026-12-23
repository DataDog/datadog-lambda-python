import os

import pytest
from ddtrace.trace import tracer

from datadog_lambda import tracing
from datadog_lambda.config import config

# tests/integration needs deployed AWS resources; scripts/run_integration_tests.sh
# runs it. Paths here are relative to this file, so this works from any directory.
collect_ignore = ["integration"]


@pytest.fixture(autouse=True)
def reset_config():
    config._reset()


@pytest.fixture(autouse=True)
def restore_dd_requests_service_name():
    # Tests change the environment with monkeypatch, but the wrapper also sets
    # DD_REQUESTS_SERVICE_NAME itself whenever it wraps a handler, as it does in
    # production. Put it back so later tests don't inherit it. (monkeypatch
    # can't do this: delenv records nothing when the variable isn't set.)
    saved = os.environ.get("DD_REQUESTS_SERVICE_NAME")
    yield
    if saved is None:
        os.environ.pop("DD_REQUESTS_SERVICE_NAME", None)
    else:
        os.environ["DD_REQUESTS_SERVICE_NAME"] = saved


@pytest.fixture(autouse=True)
def restore_service_mapping():
    # tracing.service_mapping is a module-level dict built from
    # DD_SERVICE_MAPPING at import time; tests change it in place.
    saved = dict(tracing.service_mapping)
    yield
    tracing.service_mapping.clear()
    tracing.service_mapping.update(saved)


@pytest.fixture(autouse=True)
def clear_active_trace_context():
    # create_inferred_span and extract_dd_trace_context activate a context on
    # the global tracer, as they do in production. Clear it so later tests
    # don't inherit an active trace.
    yield
    tracer.context_provider.activate(None)
