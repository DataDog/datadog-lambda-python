"""Structured snapshots of every span field, outgoing request header, metric
field, and any other log line for the baseline invocations (see
harness/snapshots.py).

To create or update the expected files, see "Snapshots" in CONTRIBUTING.md.
"""

from __future__ import annotations

import os

import pytest

from .conftest import BASELINE_FUNCTIONS, EVENT_NAMES
from .harness import settings as settings_mod
from .harness import snapshots

UPDATE = os.environ.get("UPDATE_EXPECTED") == "true"
ACCOUNT_ID = settings_mod.LAMBDA_ROLE_ARN.split(":")[4]

CASES = [(fn, ev) for fn in BASELINE_FUNCTIONS for ev in EVENT_NAMES]


@pytest.fixture(params=CASES, ids=["%s-%s" % c for c in CASES])
def case(request, baseline_invocations, run_settings):
    fn, event_name = request.param
    inv = baseline_invocations[(fn, event_name)]
    ctx = snapshots.Context(
        function_name=inv.function_name,
        request_id=inv.request_id,
        account_id=ACCOUNT_ID,
        runtime=run_settings.runtime,
        runtime_key=run_settings.runtime_key,
    )
    return fn, event_name, inv, ctx


def _check(category, actual, fn, event_name, run_settings):
    rk, arch = run_settings.runtime_key, run_settings.arch
    if UPDATE:
        path = snapshots.write_current(category, rk, arch, fn, event_name, actual)
        print("wrote %s" % path)
        return
    path = snapshots.resolve(category, rk, arch, fn, event_name)
    if path is None:
        pytest.fail(
            "No %s snapshot for %s/%s on %s-%s. Generate one with UPDATE_EXPECTED=true "
            "(see CONTRIBUTING.md)." % (category, fn, event_name, rk, arch)
        )
    expected = path.read_text()
    if expected != snapshots.dumps(actual):
        name = str(path.relative_to(snapshots.EXPECTED_DIR))
        pytest.fail(
            "%s differ from %s:\n%s"
            % (category, name, snapshots.diff(expected, actual, name)),
            pytrace=False,
        )


def test_span_snapshot(case, run_settings):
    fn, event_name, inv, ctx = case
    raw = [s.raw for s in inv.logs.spans]
    _check("spans", snapshots.normalize_spans(raw, ctx), fn, event_name, run_settings)


def test_request_snapshot(case, run_settings):
    fn, event_name, inv, ctx = case
    actual = snapshots.normalize_requests(inv.logs.http_requests, ctx)
    _check("requests", actual, fn, event_name, run_settings)


def test_metric_snapshot(case, run_settings):
    fn, event_name, inv, ctx = case
    actual = snapshots.normalize_metrics(inv.logs.metrics, ctx)
    _check("metrics", actual, fn, event_name, run_settings)


def test_log_snapshot(case, run_settings):
    """Warnings, prints, and anything else unexpected in the logs."""
    fn, event_name, inv, ctx = case
    actual = snapshots.normalize_log_lines(inv.logs.other_lines, ctx)
    _check("logs", actual, fn, event_name, run_settings)
