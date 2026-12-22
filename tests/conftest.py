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
def restore_environ():
    # Many tests set os.environ directly without cleaning up. Restore it in
    # place, so code holding a reference to os.environ sees the restored values.
    saved = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(saved)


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
