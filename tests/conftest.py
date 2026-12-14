import pytest

from datadog_lambda.config import config

# tests/integration needs deployed AWS resources; scripts/run_integration_tests.sh
# runs it. Paths here are relative to this file, so this works from any directory.
collect_ignore = ["integration"]


@pytest.fixture(autouse=True)
def reset_config():
    config._reset()
