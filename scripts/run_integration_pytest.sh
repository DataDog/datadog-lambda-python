#!/bin/bash

# Unless explicitly stated otherwise all files in this repository are licensed
# under the Apache License Version 2.0.
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026 Datadog, Inc.

# Runs the pytest integration suite in tests/integration (SAM-deployed stack).
#
# Usage, from the repo root:
#   PYTHON_VERSION=3.13 ARCH=amd64 DD_API_KEY=XXXX \
#     aws-vault exec sso-serverless-sandbox-account-admin -- ./scripts/run_integration_pytest.sh
#
# Optional:
#   BUILD_LAYERS=true                build the layer first
#   DD_EXTENSION_LAYER_VERSION=N     pin the Datadog Extension version (default: latest;
#                                    "none" skips the extension / mock intake tests)
#   INTEGRATION_STACK_NAME=...       reuse a deployed stack (kept afterwards)
#   KEEP_STACK=true                  keep the stack for debugging
# Extra arguments are passed to pytest, e.g. -k sqs

set -e

scripts_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(dirname "$scripts_dir")

for var in PYTHON_VERSION ARCH DD_API_KEY; do
    if [ -z "${!var}" ]; then
        echo "$var must be set"
        exit 1
    fi
done

if [ -n "$BUILD_LAYERS" ]; then
    PYTHON_VERSION=$PYTHON_VERSION ARCH=$ARCH "$scripts_dir/build_layers.sh"
fi

marker_args=()
if [ "$DD_EXTENSION_LAYER_VERSION" = "none" ]; then
    echo "DD_EXTENSION_LAYER_VERSION=none, skipping extension tests"
    marker_args=(-m "not extension")
fi

cd "$repo_dir/tests/integration"
python -m pytest "${marker_args[@]}" "$@"
