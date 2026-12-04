import pytest

from datadog_lambda.config import config

# tests/integration deploys AWS resources; it runs from its own directory
# (cd tests/integration && pytest), never as part of the unit tests.
collect_ignore = ["integration"]


@pytest.fixture(autouse=True)
def reset_config():
    config._reset()
