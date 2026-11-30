"""Deploy the test stack, invoke functions, and read their logs."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from . import requirements as requirements_mod
from . import settings as settings_mod
from .intake import IntakeRequest, parse_requests
from .logs import InvocationLogs, split_invocations

BUILD_DIR = settings_mod.INTEGRATION_DIR / ".build"
_BOTO_CONFIG = Config(retries={"max_attempts": 10, "mode": "adaptive"})


def _client(service: str, region: str):
    return boto3.client(service, region_name=region, config=_BOTO_CONFIG)


# --------------------------------------------------------------------------
# Stack lifecycle
# --------------------------------------------------------------------------


def stage_artifacts(s: settings_mod.Settings) -> None:
    """Put the layer zip and the requirements layer where template.yaml expects them."""
    if not s.layer_zip.exists():
        raise RuntimeError(
            "Layer %s not found. Build it first: PYTHON_VERSION=%s ARCH=%s ./scripts/build_layers.sh"
            % (s.layer_zip, s.python_version, s.arch)
        )
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    BUILD_DIR.mkdir(parents=True)
    shutil.copy(s.layer_zip, BUILD_DIR / "datadog_layer.zip")

    # pip would evaluate markers against CI's Python, not the target runtime.
    requirements = BUILD_DIR / "requirements.txt"
    source = (settings_mod.INTEGRATION_DIR / "requirements.txt").read_text()
    resolved = requirements_mod.resolve(source.splitlines(), s.python_version, s.arch)
    requirements.write_text("\n".join(resolved) + "\n")
    print("Requirements layer for %s: %s" % (s.runtime, ", ".join(resolved)))

    # Built here (not by sam package) so the extension keeps its executable bit.
    mock_intake = settings_mod.INTEGRATION_DIR / "mock_intake" / "mock-intake"
    with zipfile.ZipFile(BUILD_DIR / "mock_intake_layer.zip", "w") as zf:
        info = zipfile.ZipInfo("extensions/mock-intake")
        info.external_attr = 0o100755 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(info, mock_intake.read_bytes())

    platform = "manylinux2014_" + ("x86_64" if s.arch == "amd64" else "aarch64")
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--quiet",
            "--no-deps",
            "--only-binary=:all:",
            "--platform",
            platform,
            "--implementation",
            "cp",
            "--python-version",
            s.python_version,
            "-r",
            str(requirements),
            "-t",
            str(BUILD_DIR / "requirements_layer" / "python"),
        ],
        check=True,
    )


def _layer_version_exists(lambda_client, arn: str) -> bool:
    try:
        lambda_client.get_layer_version_by_arn(Arn=arn)
        return True
    except ClientError as e:
        # A missing version of another account's layer can come back as
        # AccessDenied instead of NotFound.
        if e.response["Error"]["Code"] in (
            "ResourceNotFoundException",
            "AccessDeniedException",
        ):
            return False
        raise


def resolve_latest_layer_version(region: str, base_arn: str) -> int:
    """Find the newest version of a public layer.

    ListLayerVersions is not allowed across accounts, but GetLayerVersion is,
    so probe: double until a version is missing, then binary search. Assumes
    versions are never deleted (true for Datadog's published layers).
    """
    client = _client("lambda", region)

    def exists(n: int) -> bool:
        return _layer_version_exists(client, "%s:%d" % (base_arn, n))

    if not exists(1):
        raise RuntimeError("Layer %s has no version 1, or is not readable" % base_arn)
    low, high = 1, 2
    while exists(high):
        low, high = high, high * 2
    # Invariant: low exists, high does not.
    while high - low > 1:
        mid = (low + high) // 2
        if exists(mid):
            low = mid
        else:
            high = mid
    return low


def extension_layer_arn(s: settings_mod.Settings) -> Optional[str]:
    if not s.extension_enabled:
        return None
    version = s.extension_layer_version
    if version == "latest":
        version = str(
            resolve_latest_layer_version(s.region, s.extension_layer_base_arn)
        )
        print("Using latest Datadog Extension layer version: %s" % version)
    return "%s:%s" % (s.extension_layer_base_arn, version)


# CloudFormation's TemplateBody limit; larger templates go through S3.
_MAX_TEMPLATE_BODY = 51200


def package(s: settings_mod.Settings) -> dict:
    """Upload code and layers to S3 and return the packaged SAM template."""
    from samtranslator.yaml_helper import yaml_parse

    packaged = BUILD_DIR / "packaged.yaml"
    subprocess.run(
        [
            "sam",
            "package",
            "--template-file",
            str(settings_mod.INTEGRATION_DIR / "template.yaml"),
            "--s3-bucket",
            settings_mod.DEPLOYMENT_BUCKET,
            "--s3-prefix",
            s.stack_name,
            "--region",
            s.region,
            "--output-template-file",
            str(packaged),
        ],
        cwd=str(settings_mod.INTEGRATION_DIR),
        env=dict(os.environ, SAM_CLI_TELEMETRY="0"),
        check=True,
    )
    return yaml_parse(packaged.read_text())


def translate(sam_template: dict, region: str) -> dict:
    """Expand the SAM transform locally into plain CloudFormation.

    The CI deployer role may not use the Serverless transform (that needs
    cloudformation:CreateChangeSet on the transform), so the stack is created
    from the expanded template instead. No parameter values are passed: Refs
    stay in the template and CloudFormation resolves them, so secrets are never
    written into it.
    """
    from samtranslator.parser.parser import Parser
    from samtranslator.translator.translator import Translator

    translator = Translator(
        managed_policy_map={},
        sam_parser=Parser(),
        boto_session=boto3.Session(region_name=region),
    )
    return translator.translate(
        sam_template, parameter_values={}, get_managed_policy_map=lambda: {}
    )


def _print_stack_failures(cfn, stack_name: str) -> None:
    try:
        events = cfn.describe_stack_events(StackName=stack_name)["StackEvents"]
    except ClientError:
        return
    for e in reversed(events):
        if e["ResourceStatus"].endswith("_FAILED"):
            print(
                "  %s %s: %s"
                % (
                    e["LogicalResourceId"],
                    e["ResourceStatus"],
                    e.get("ResourceStatusReason", ""),
                )
            )


def deploy(s: settings_mod.Settings, mock_intake_api_key: str) -> None:
    stage_artifacts(s)
    parameters = {
        "RunId": s.run_id,
        "Runtime": s.runtime,
        "RuntimeKey": s.runtime_key,
        "Architecture": s.lambda_arch,
        "LambdaRoleArn": settings_mod.LAMBDA_ROLE_ARN,
        "DdApiKey": s.dd_api_key,
        "MockIntakeApiKey": mock_intake_api_key,
        "ExtensionLayerArn": extension_layer_arn(s) or "",
    }
    template = translate(package(s), s.region)
    body = json.dumps(template)
    (BUILD_DIR / "cloudformation.json").write_text(json.dumps(template, indent=2))

    cfn = _client("cloudformation", s.region)
    kwargs = {
        "StackName": s.stack_name,
        "Parameters": [
            {"ParameterKey": k, "ParameterValue": v} for k, v in parameters.items()
        ],
        # Keep failed resources around long enough to report why they failed;
        # the caller deletes the stack afterwards.
        "OnFailure": "DO_NOTHING",
    }
    if len(body.encode("utf-8")) <= _MAX_TEMPLATE_BODY:
        kwargs["TemplateBody"] = body
    else:
        key = "%s/cloudformation.json" % s.stack_name
        _client("s3", s.region).put_object(
            Bucket=settings_mod.DEPLOYMENT_BUCKET, Key=key, Body=body.encode("utf-8")
        )
        kwargs["TemplateURL"] = "https://%s.s3.%s.amazonaws.com/%s" % (
            settings_mod.DEPLOYMENT_BUCKET,
            s.region,
            key,
        )

    print("Creating stack %s" % s.stack_name, flush=True)
    cfn.create_stack(**kwargs)
    try:
        cfn.get_waiter("stack_create_complete").wait(
            StackName=s.stack_name, WaiterConfig={"Delay": 10, "MaxAttempts": 90}
        )
    except Exception:
        print("Stack %s failed to create:" % s.stack_name)
        _print_stack_failures(cfn, s.stack_name)
        raise RuntimeError("creating stack %s failed" % s.stack_name)
    print("Stack %s created" % s.stack_name, flush=True)


def stack_outputs(s: settings_mod.Settings) -> Dict[str, str]:
    cfn = _client("cloudformation", s.region)
    stack = cfn.describe_stacks(StackName=s.stack_name)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def delete(s: settings_mod.Settings) -> None:
    cfn = _client("cloudformation", s.region)
    print("Deleting stack %s" % s.stack_name)
    cfn.delete_stack(StackName=s.stack_name)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=s.stack_name, WaiterConfig={"Delay": 10, "MaxAttempts": 90}
    )
    # Remove the packaged artifacts sam uploaded for this stack.
    s3 = _client("s3", s.region)
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(
        Bucket=settings_mod.DEPLOYMENT_BUCKET, Prefix=s.stack_name + "/"
    ):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(
                Bucket=settings_mod.DEPLOYMENT_BUCKET, Delete={"Objects": keys}
            )


# --------------------------------------------------------------------------
# Invocations and logs
# --------------------------------------------------------------------------


@dataclass
class Invocation:
    function_name: str
    request_id: str
    response: Any
    function_error: Optional[str]
    logs: Optional[InvocationLogs] = None


def invoke(region: str, function_name: str, event: Any) -> Invocation:
    resp = _client("lambda", region).invoke(
        FunctionName=function_name,
        Payload=json.dumps(event).encode("utf-8"),
    )
    payload = resp["Payload"].read()
    try:
        response = json.loads(payload) if payload else None
    except ValueError:
        response = payload.decode("utf-8", "replace")
    return Invocation(
        function_name=function_name,
        # For Invoke, the API request ID is the invocation's request ID.
        request_id=resp["ResponseMetadata"]["RequestId"],
        response=response,
        function_error=resp.get("FunctionError"),
    )


def force_cold_start(region: str, function_name: str) -> None:
    """Make the next invocation start a new execution environment, by changing
    an environment variable (Lambda recycles environments on config changes)."""
    client = _client("lambda", region)
    config = client.get_function_configuration(FunctionName=function_name)
    variables = dict(config.get("Environment", {}).get("Variables", {}))
    variables["INTEGRATION_TEST_SANDBOX_ID"] = "%d" % time.time_ns()
    client.update_function_configuration(
        FunctionName=function_name, Environment={"Variables": variables}
    )
    client.get_waiter("function_updated_v2").wait(FunctionName=function_name)


def _read_log_group(logs_client, log_group: str) -> Dict[str, List[str]]:
    """Return {log_stream_name: [messages in ingestion order]}."""
    streams: Dict[str, List[str]] = {}
    paginator = logs_client.get_paginator("describe_log_streams")
    try:
        pages = list(paginator.paginate(logGroupName=log_group))
    except logs_client.exceptions.ResourceNotFoundException:
        return streams
    for page in pages:
        for stream in page["logStreams"]:
            name = stream["logStreamName"]
            messages: List[str] = []
            token = None
            while True:
                kwargs = {
                    "logGroupName": log_group,
                    "logStreamName": name,
                    "startFromHead": True,
                }
                if token:
                    kwargs["nextToken"] = token
                resp = logs_client.get_log_events(**kwargs)
                messages.extend(e["message"] for e in resp["events"])
                if resp.get("nextForwardToken") in (None, token):
                    break
                token = resp["nextForwardToken"]
            streams[name] = messages
    return streams


def read_log_lines(region: str, function_name: str) -> List[str]:
    """Every log line of a function, stream by stream."""
    streams = _read_log_group(_client("logs", region), "/aws/lambda/" + function_name)
    return [line for lines in streams.values() for line in lines]


def _poll(
    fetch: Callable[[], Any], done: Callable[[Any], bool], timeout_s: float, what: str
) -> Any:
    deadline = time.monotonic() + timeout_s
    delay = 3.0
    while True:
        result = fetch()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise TimeoutError("Timed out after %ss waiting for %s" % (timeout_s, what))
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def wait_for_logs(
    region: str, function_name: str, request_ids: List[str], timeout_s: float = 180
) -> Dict[str, InvocationLogs]:
    """Wait until every request ID has a REPORT line in CloudWatch, then parse."""
    logs_client = _client("logs", region)
    log_group = "/aws/lambda/" + function_name

    def fetch() -> Dict[str, InvocationLogs]:
        parsed: Dict[str, InvocationLogs] = {}
        for lines in _read_log_group(logs_client, log_group).values():
            parsed.update(split_invocations(lines))
        return parsed

    def done(parsed: Dict[str, InvocationLogs]) -> bool:
        return all(rid in parsed and parsed[rid].complete for rid in request_ids)

    return _poll(
        fetch,
        done,
        timeout_s,
        "logs of %d invocations of %s" % (len(request_ids), function_name),
    )


def wait_for_intake(
    region: str,
    function_name: str,
    done: Callable[[List[IntakeRequest]], bool],
    timeout_s: float = 180,
) -> List[IntakeRequest]:
    """Poll a function's logs until the requests its mock intake extension
    recorded satisfy `done(requests)`."""
    logs_client = _client("logs", region)
    log_group = "/aws/lambda/" + function_name

    def fetch() -> List[IntakeRequest]:
        lines: List[str] = []
        for stream_lines in _read_log_group(logs_client, log_group).values():
            lines.extend(stream_lines)
        return parse_requests(lines)

    return _poll(fetch, done, timeout_s, "mock intake requests")
