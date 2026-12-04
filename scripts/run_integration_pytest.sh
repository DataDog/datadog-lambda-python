#!/bin/bash

# Unless explicitly stated otherwise all files in this repository are licensed
# under the Apache License Version 2.0.
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026 Datadog, Inc.

# Runs the pytest integration suite in tests/integration (SAM-deployed stack).
#
# Usage, from the repo root:
#   ARCH=amd64 DD_API_KEY=XXXX \
#     aws-vault exec sso-serverless-sandbox-account-admin -- ./scripts/run_integration_pytest.sh
#
# DD_API_KEY_SECRET_ARN can stand in for DD_API_KEY. The deployed functions read
# the key from Secrets Manager themselves, so the role they run as must be
# allowed to read that secret.
#
# Runs every Python version in python_versions.yaml, one after another (each
# deploys its own stack), unless PYTHON_VERSION is set.
#
# Optional:
#   PYTHON_VERSION=3.13              run one version only (shorthand like 13 works too)
#   BUILD_LAYERS=true                build the layer(s) first
#   DD_EXTENSION_LAYER_VERSION=N     Datadog Extension layer version (default: the pin in
#                                    tests/integration/harness/settings.py;
#                                    "none" skips the extension / mock intake tests)
#   INTEGRATION_STACK_NAME=...       reuse a deployed stack (kept afterwards); needs PYTHON_VERSION
#   KEEP_STACK=true                  keep the stack(s) for debugging
#   UPDATE_EXPECTED=true             write snapshots instead of comparing (see CONTRIBUTING.md)
# Extra arguments are passed to pytest, e.g. -k sqs. With several versions,
# --junitxml=<file>.xml writes one <file>-<version>.xml per version.

set -e

scripts_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(dirname "$scripts_dir")
source "$scripts_dir/python_versions.sh"

if [ -z "$ARCH" ]; then
    echo "ARCH must be set"
    exit 1
fi

if [ -z "$DD_API_KEY" ] && [ -z "$DD_API_KEY_SECRET_ARN" ]; then
    echo "DD_API_KEY or DD_API_KEY_SECRET_ARN must be set"
    exit 1
fi

if [ -n "$PYTHON_VERSION" ]; then
    if [[ "$PYTHON_VERSION" =~ ^[0-9]+$ ]]; then
        PYTHON_VERSION="3.${PYTHON_VERSION}"
    fi
    if [[ ! " ${SUPPORTED_PYTHON_VERSIONS[*]} " =~ " ${PYTHON_VERSION} " ]]; then
        echo "Python version $PYTHON_VERSION is not supported. Choose from: ${SUPPORTED_PYTHON_VERSIONS[*]}"
        exit 1
    fi
    versions=("$PYTHON_VERSION")
else
    if [ -n "$INTEGRATION_STACK_NAME" ]; then
        echo "INTEGRATION_STACK_NAME reuses one runtime's stack; set PYTHON_VERSION too"
        exit 1
    fi
    versions=("${SUPPORTED_PYTHON_VERSIONS[@]}")
    echo "PYTHON_VERSION not set, running all versions: ${versions[*]}"
fi

marker_args=()
if [ "$DD_EXTENSION_LAYER_VERSION" = "none" ]; then
    echo "DD_EXTENSION_LAYER_VERSION=none, skipping extension tests"
    marker_args=(-m "not extension")
fi

failed=()
for version in "${versions[@]}"; do
    echo "=== Python $version ($ARCH) ==="

    # One JUnit file per version, so runs don't overwrite each other.
    pytest_args=()
    for arg in "$@"; do
        if [ ${#versions[@]} -gt 1 ] && [[ "$arg" == --junitxml=*.xml ]]; then
            arg="${arg%.xml}-${version}.xml"
        fi
        pytest_args+=("$arg")
    done

    # Keep going after a failure, so one run covers every version.
    set +e
    (
        set -e
        if [ -n "$BUILD_LAYERS" ]; then
            PYTHON_VERSION=$version ARCH=$ARCH "$scripts_dir/build_layers.sh"
        fi
        cd "$repo_dir/tests/integration"
        PYTHON_VERSION=$version python -m pytest "${marker_args[@]}" "${pytest_args[@]}"
    )
    status=$?
    set -e
    if [ $status -ne 0 ]; then
        failed+=("$version")
    fi
done

if [ ${#versions[@]} -gt 1 ]; then
    echo "=== Ran ${#versions[@]} versions on $ARCH; failed: ${failed[*]:-none} ==="
fi
[ ${#failed[@]} -eq 0 ]
