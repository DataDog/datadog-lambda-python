"""Run settings, read from the environment."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

INTEGRATION_DIR = Path(__file__).resolve().parent.parent
REPO_DIR = INTEGRATION_DIR.parent.parent

INPUT_EVENTS_DIR = INTEGRATION_DIR / "input_events"
# Sorted, so the first invocation of each function (the cold start) is always
# the same event.
EVENT_NAMES: List[str] = sorted(p.stem for p in INPUT_EVENTS_DIR.glob("*.json"))
# Baseline function key -> name of the stack output holding its function name.
# Keys match the function directories under expected/.
BASELINE_FUNCTIONS = {
    "async-metrics": "AsyncMetricsFunctionName",
    "sync-metrics": "SyncMetricsFunctionName",
}

# Names must start with "integration-tests" for the sandbox IAM policies, and
# every function must use this role.
SERVICE = "integration-tests-python"
LAMBDA_ROLE_ARN = (
    "arn:aws:iam::425362996713:role/serverless-integration-test-lambda-role"
)
DEPLOYMENT_BUCKET = "integration-tests-serververless-deployment-bucket"
DEFAULT_REGION = "eu-west-1"
DATADOG_EXTENSION_ACCOUNT = "464622532012"
# Datadog Extension layer version used when DD_EXTENSION_LAYER_VERSION is unset.
# The one place the pin lives: CI, the run script, and the docs all defer to it.
DEFAULT_EXTENSION_LAYER_VERSION = "105"


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError("%s must be set to run the integration tests" % name)
    return value


@dataclass(frozen=True)
class Settings:
    python_version: str  # "3.13"
    arch: str  # "amd64" | "arm64"
    region: str
    run_id: str
    # repr=False: pytest prints fixture values in failure tracebacks.
    dd_api_key: str = field(repr=False)
    # Secrets Manager ARN the deployed functions read the key from, instead of
    # dd_api_key. Empty when the plaintext key is used.
    dd_api_key_secret_arn: str
    # A layer version number, or "none" to
    # deploy without the extension function.
    extension_layer_version: str
    # Reuse an already-deployed stack instead of deploying (and keep it afterwards).
    # Function names are read from the stack outputs, so run_id is unused then.
    existing_stack: Optional[str]
    keep_stack: bool

    @property
    def runtime(self) -> str:
        return "python" + self.python_version

    @property
    def runtime_key(self) -> str:
        # python3.13 -> python313, used in function names (matches the old suite)
        return "python" + self.python_version.replace(".", "")

    @property
    def lambda_arch(self) -> str:
        return "x86_64" if self.arch == "amd64" else "arm64"

    @property
    def stack_name(self) -> str:
        return self.existing_stack or "%s-%s" % (SERVICE, self.run_id)

    @property
    def layer_zip(self) -> Path:
        return (
            REPO_DIR
            / ".layers"
            / ("datadog_lambda_py-%s-%s.zip" % (self.arch, self.python_version))
        )

    @property
    def extension_enabled(self) -> bool:
        return self.extension_layer_version != "none"

    @property
    def extension_layer_base_arn(self) -> str:
        """The Datadog Extension layer ARN without the version suffix."""
        name = "Datadog-Extension" + ("-ARM" if self.arch == "arm64" else "")
        return "arn:aws:lambda:%s:%s:layer:%s" % (
            self.region,
            DATADOG_EXTENSION_ACCOUNT,
            name,
        )


def load() -> Settings:
    extension_layer_version = (
        os.environ.get("DD_EXTENSION_LAYER_VERSION") or DEFAULT_EXTENSION_LAYER_VERSION
    ).lower()
    if extension_layer_version != "none" and not extension_layer_version.isdigit():
        raise RuntimeError(
            "DD_EXTENSION_LAYER_VERSION must be a layer version number or 'none', got %r"
            % extension_layer_version
        )
    arch = _required("ARCH")
    if arch not in ("amd64", "arm64"):
        raise RuntimeError("ARCH must be amd64 or arm64, got %r" % arch)
    existing_stack = os.environ.get("INTEGRATION_STACK_NAME") or None
    dd_api_key = os.environ.get("DD_API_KEY", "")
    dd_api_key_secret_arn = os.environ.get("DD_API_KEY_SECRET_ARN", "")
    if not dd_api_key and not dd_api_key_secret_arn:
        raise RuntimeError(
            "DD_API_KEY or DD_API_KEY_SECRET_ARN must be set to run the integration tests"
        )
    return Settings(
        python_version=_required("PYTHON_VERSION"),
        arch=arch,
        region=os.environ.get("INTEGRATION_REGION") or DEFAULT_REGION,
        run_id=os.environ.get("INTEGRATION_RUN_ID") or secrets.token_hex(4),
        dd_api_key=dd_api_key,
        dd_api_key_secret_arn=dd_api_key_secret_arn,
        extension_layer_version=extension_layer_version,
        existing_stack=existing_stack,
        keep_stack=bool(existing_stack) or os.environ.get("KEEP_STACK") == "true",
    )
