#!/bin/sh
set -e

PYTHON_VERSION=$(python -c 'import sys; print(sys.version_info.major)')
# Pin Black's dependencies with tests/constraints.txt. The GitHub workflow sets
# TEST_CONSTRAINTS to empty on scheduled runs to install the newest versions.
pip install -Iv black==25.11.0 ${TEST_CONSTRAINTS--c tests/constraints.txt}

python -m black --check datadog_lambda/ --diff
python -m black --check tests --diff



