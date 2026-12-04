"""Structured snapshots of every span field, outgoing request header, and metric
field for the baseline invocations (see harness/snapshots.py). Unexpected log
output is asserted in test_baseline.py instead.

To create or update the expected files, see "Snapshots" in CONTRIBUTING.md.
"""

from __future__ import annotations

import os

import pytest

from .harness import settings as settings_mod
from .harness import snapshots

UPDATE = os.environ.get("UPDATE_EXPECTED") == "true"
ACCOUNT_ID = settings_mod.LAMBDA_ROLE_ARN.split(":")[4]

# Metrics that only some events emit. They are asserted in test_baseline.py and
# left out of the per-function metrics snapshot.
EVENT_SPECIFIC_METRICS = {"datadog.serverless.dynamodb.stream.type"}


@pytest.fixture
def snapshot_case(case, run_settings):
    """The shared case, plus the run-specific values the normalizers replace."""
    fn, event_name, inv = case
    ctx = snapshots.Context(
        function_name=inv.function_name,
        request_id=inv.request_id,
        account_id=ACCOUNT_ID,
        runtime=run_settings.runtime,
        runtime_key=run_settings.runtime_key,
    )
    return fn, event_name, inv, ctx


def _check(category, actual, fn, event_name, run_settings):
    """event_name is None for function-level categories (metrics)."""
    rk, arch = run_settings.runtime_key, run_settings.arch
    label = fn if event_name is None else "%s/%s" % (fn, event_name)
    if UPDATE:
        path = snapshots.write_current(category, rk, arch, fn, event_name, actual)
        print("wrote %s" % path)
        return
    path = snapshots.resolve(category, rk, arch, fn, event_name)
    if path is None:
        pytest.fail(
            "No %s snapshot for %s on %s-%s. Generate one with UPDATE_EXPECTED=true "
            "(see CONTRIBUTING.md)." % (category, label, rk, arch)
        )
    expected = path.read_text()
    if expected != snapshots.dumps(actual):
        name = str(path.relative_to(snapshots.EXPECTED_DIR))
        pytest.fail(
            "%s differ from %s:\n%s"
            % (category, name, snapshots.diff(expected, actual, name)),
            pytrace=False,
        )


def test_span_snapshot(snapshot_case, run_settings):
    fn, event_name, inv, ctx = snapshot_case
    raw = [s.raw for s in inv.logs.spans]
    _check("spans", snapshots.normalize_spans(raw, ctx), fn, event_name, run_settings)


def test_request_snapshot(snapshot_case, run_settings):
    fn, event_name, inv, ctx = snapshot_case
    actual = snapshots.normalize_requests(inv.logs.http_requests, ctx)
    _check("requests", actual, fn, event_name, run_settings)


def test_metric_snapshot(snapshot_case, run_settings):
    """One snapshot per function: every event must produce the same metrics,
    apart from the event-specific ones."""
    fn, _, inv, ctx = snapshot_case
    actual = [
        m
        for m in snapshots.normalize_metrics(inv.logs.metrics, ctx)
        if m["m"] not in EVENT_SPECIFIC_METRICS
    ]
    _check("metrics", actual, fn, None, run_settings)
