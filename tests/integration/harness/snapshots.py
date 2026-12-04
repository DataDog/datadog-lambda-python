"""Structured snapshots of spans, outgoing requests, and metrics.

Each invocation's output is normalized (only values that legitimately change
between runs are replaced with placeholders), then compared with a checked-in
JSON file. Unlike the old line-sorted text snapshots, span parent links are
kept (as labels), and every tag and header is compared.

Layout (see LEVELS):
  spans:    expected/spans/<variant>/<function>/<event>.json
  requests: expected/requests/<variant>/<function>/<event>.json for events
            that differ from the function's default, and
            expected/requests/<variant>/<function>.json for the function default
  metrics:  expected/metrics/<variant>/<function>.json
where variant is the most specific of "<runtime_key>-<arch>", "<runtime_key>",
"default" that exists. Event files win over function files. `UPDATE_EXPECTED=true`
writes "<runtime_key>-<arch>" files for the current run;
`python -m harness.snapshots dedupe` (from tests/integration) folds them into
the fewest files that resolve every case to the same content.

Pure Python, no AWS dependencies; unit tested in tests/test_integration_harness.py.
"""

from __future__ import annotations

import difflib
import json
import re
import shutil
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import settings

EXPECTED_DIR = Path(__file__).resolve().parent.parent / "expected"
# Which file levels a category uses:
#   "event"     <variant>/<function>/<event>.json, one per event
#   "function"  <variant>/<function>.json, shared by every event
# Event files win over function files, and a runtime's file wins over "default".
LEVELS = {
    "spans": ("event",),
    "requests": ("event", "function"),
    "metrics": ("function",),
}
CATEGORIES = tuple(LEVELS)
ARCHES = ("amd64", "arm64")

_MIN_LITERAL_LEN = 8
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+(?:\.?(?:dev|rc|a|b)\d+)?")
_ARCH_RE = re.compile(r"\b(?:x86_64|aarch64)\b")
_TRACEPARENT_RE = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-([0-9a-f]{2})$")


@dataclass(frozen=True)
class Context:
    """Run-specific literals to replace, so snapshots are stable across runs."""

    function_name: str
    request_id: str
    account_id: str
    runtime: str  # python3.13
    runtime_key: str  # python313

    def substitutions(self) -> List[Tuple[str, str]]:
        # Longest first: the function name contains the runtime key.
        return [
            (self.function_name, "<function_name>"),
            (self.function_name.lower(), "<function_name>"),
            (self.request_id, "<request_id>"),
            (self.account_id, "<account_id>"),
            (self.runtime, "<runtime>"),
            (self.runtime_key, "<runtime_key>"),
        ]


def _sub_literals(value: Any, ctx: Context) -> Any:
    if isinstance(value, str):
        for literal, placeholder in ctx.substitutions():
            # Short literals would match inside unrelated text.
            if len(literal) >= _MIN_LITERAL_LEN:
                value = value.replace(literal, placeholder)
        return value
    if isinstance(value, list):
        return [_sub_literals(v, ctx) for v in value]
    if isinstance(value, dict):
        return {k: _sub_literals(v, ctx) for k, v in value.items()}
    return value


# User agents of the clients the handler and library use, whose versions change
# with dependency bumps. Other user agents (such as a browser's in an input
# event) are compared exactly.
_CLIENT_USER_AGENT_PREFIXES = ("python-requests/", "datadogpy/")


def _versions(value: str) -> str:
    if not value.startswith(_CLIENT_USER_AGENT_PREFIXES):
        return value
    return _ARCH_RE.sub("<arch>", _VERSION_RE.sub("X", value))


# --------------------------------------------------------------------------
# Spans
# --------------------------------------------------------------------------

# Values that change on every run. Keys not listed are compared exactly.
_SPAN_META_RULES = {
    "runtime-id": lambda v: "<uuid>",
    "_dd.p.tid": lambda v: "<hex>" if re.fullmatch(r"[0-9a-f]{16}", v) else v,
    "datadog_lambda": lambda v: "<version>",
    "dd_trace": lambda v: "<version>",
    "http.useragent": _versions,
}
_SPAN_METRIC_RULES = {
    "process_id": lambda v: "<pid>",
}


def span_label(raw: Dict[str, Any]) -> str:
    meta = raw.get("meta", {})
    label = "%s %s" % (raw.get("name"), raw.get("resource"))
    if meta.get("http.url"):
        label += " " + meta["http.url"]
    return label


# Per-span fields that change on every run; links between spans are checked by
# ID in test_baseline.py and recorded here as parent labels.
_SPAN_DROPPED_FIELDS = ("trace_id", "span_id", "parent_id", "start", "duration")


def _link_id(value: Any) -> Any:
    # Span pointer links carry zero IDs; anything else is run-specific.
    try:
        return value if int(str(value), 16) == 0 else "<id>"
    except ValueError:
        return value


def _normalize_span_link(link: Dict[str, Any]) -> Dict[str, Any]:
    link = dict(link)
    for key in ("trace_id", "span_id", "trace_id_high"):
        if key in link:
            link[key] = _link_id(link[key])
    return link


def normalize_spans(raw_spans: Iterable[Dict[str, Any]], ctx: Context) -> List[Dict]:
    """Every span field except IDs and timings; each span records its parent's label."""
    raw_spans = list(raw_spans)
    by_id = {str(s.get("span_id")): s for s in raw_spans}
    out = []
    for raw in raw_spans:
        parent = by_id.get(str(raw.get("parent_id")))
        span = {k: v for k, v in raw.items() if k not in _SPAN_DROPPED_FIELDS}
        span["meta"] = {
            k: _SPAN_META_RULES[k](v) if k in _SPAN_META_RULES else v
            for k, v in raw.get("meta", {}).items()
        }
        span["metrics"] = {
            k: _SPAN_METRIC_RULES[k](v) if k in _SPAN_METRIC_RULES else v
            for k, v in raw.get("metrics", {}).items()
        }
        if "span_links" in raw:
            span["span_links"] = [
                _normalize_span_link(link) for link in raw["span_links"]
            ]
        span["label"] = span_label(raw)
        span["parent"] = span_label(parent) if parent else None
        out.append(_sub_literals(span, ctx))
    return sorted(out, key=lambda s: (s["label"], s["parent"] or ""))


# --------------------------------------------------------------------------
# Outgoing HTTP requests (logged by DD_INTEGRATION_TEST)
# --------------------------------------------------------------------------


def _traceparent(v: str) -> str:
    m = _TRACEPARENT_RE.match(v)
    return "00-<trace_id>-<span_id>-%s" % m.group(1) if m else v


def _tracestate(v: str) -> str:
    v = re.sub(r"\bp:[0-9a-f]{16}\b", "p:<span_id>", v)
    v = re.sub(r"\bt\.tid:[0-9a-f]{16}\b", "t.tid:<hex>", v)
    # OpenTelemetry random value (W3C trace context level 2), set by ddtrace on
    # Python 3.10+. Random per trace; the threshold ("th") is stable, so it stays.
    return re.sub(r"\bot=rv:[0-9a-f]{14}\b", "ot=rv:<hex>", v)


def _digits(placeholder: str):
    return lambda v: placeholder if re.fullmatch(r"\d+", v) else v


_HEADER_RULES = {
    "traceparent": _traceparent,
    "tracestate": _tracestate,
    "x-datadog-trace-id": _digits("<id>"),
    "x-datadog-parent-id": _digits("<id>"),
    "x-datadog-tags": lambda v: re.sub(
        r"_dd\.p\.tid=[0-9a-f]{16}", "_dd.p.tid=<hex>", v
    ),
    "content-length": _digits("<n>"),
    "dd-api-key": lambda v: "<redacted>",
    "user-agent": _versions,
}


def _metric_tag(tag: str) -> str:
    key, _, value = tag.partition(":")
    if key == "datadog_lambda":
        return "datadog_lambda:<version>"
    if key == "dd_lambda_layer":
        return "dd_lambda_layer:" + _VERSION_RE.sub("<version>", value)
    # Warm or cold depends on the invocation's order, not on the code; the
    # baseline tests assert the actual value against the Lambda's init phase.
    if key == "cold_start":
        return "cold_start:<bool>"
    return tag


def _normalize_request_data(data: Any) -> Any:
    if isinstance(data, dict) and isinstance(data.get("series"), list):
        series = []
        for s in data["series"]:
            s = dict(s)
            s["points"] = [["<ts>", p[1]] for p in s.get("points", [])]
            s["tags"] = sorted(_metric_tag(t) for t in s.get("tags") or [])
            series.append(s)
        data = dict(data, series=sorted(series, key=lambda s: s.get("metric", "")))
    return data


def normalize_requests(requests: Iterable[Any], ctx: Context) -> List[Dict]:
    out = []
    for r in requests:
        headers = {}
        for key, value in r.headers.items():
            rule = _HEADER_RULES.get(key.lower())
            headers[key] = rule(value) if rule else value
        out.append(
            _sub_literals(
                {
                    "method": r.method,
                    "url": r.url,
                    "headers": headers,
                    "data": _normalize_request_data(r.data),
                },
                ctx,
            )
        )
    return sorted(out, key=lambda r: (r["method"], r["url"]))


# --------------------------------------------------------------------------
# Metrics (written to logs: enhanced metrics, and custom ones with DD_FLUSH_TO_LOG)
# --------------------------------------------------------------------------


def normalize_metrics(metrics: Iterable[Any], ctx: Context) -> List[Dict]:
    """Every logged metric field except the timestamp ("e")."""
    out = []
    for m in metrics:
        raw = dict(m.raw) if m.raw else {"m": m.name, "v": m.value, "t": m.tags}
        raw.pop("e", None)
        raw["t"] = sorted(_metric_tag(t) for t in raw.get("t") or [])
        out.append(_sub_literals(raw, ctx))
    return sorted(out, key=lambda m: (m.get("m", ""), m["t"]))


# --------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------


# Runtimes whose snapshots are identical to another runtime's. They keep no files
# of their own and fall back to the parent's. dedupe checks the equality and fails
# if it stops holding, so a divergence is never silently dropped.
SHARED_RUNTIMES = {"python39": "python38"}


def variants(runtime_key: str, arch: str) -> List[str]:
    """Lookup order, most specific first: the runtime, then any runtime it shares
    files with, then "default"."""
    order: List[str] = []
    rk: Optional[str] = runtime_key
    while rk is not None:
        order += ["%s-%s" % (rk, arch), rk]
        rk = SHARED_RUNTIMES.get(rk)
    return order + ["default"]


def _path(
    root: Path, category: str, variant: str, function: str, event: Optional[str]
) -> Path:
    """<variant>/<function>/<event>.json, or <variant>/<function>.json when the
    category is stored per function (event is None)."""
    if event is None:
        return root / category / variant / (function + ".json")
    return root / category / variant / function / (event + ".json")


# What dedupe folds: every baseline function and every input event.
FUNCTIONS = tuple(settings.BASELINE_FUNCTIONS)
EVENTS = tuple(settings.EVENT_NAMES)


def _candidates(
    category: str,
    runtime_key: str,
    arch: str,
    function: str,
    event: Optional[str],
    root: Path,
) -> List[Path]:
    """Every file that may hold this case's snapshot, most specific first."""
    paths: List[Path] = []
    if "event" in LEVELS[category] and event is not None:
        paths += [
            _path(root, category, v, function, event)
            for v in variants(runtime_key, arch)
        ]
    if "function" in LEVELS[category]:
        paths += [
            _path(root, category, v, function, None)
            for v in variants(runtime_key, arch)
        ]
    return paths


def resolve(
    category: str,
    runtime_key: str,
    arch: str,
    function: str,
    event: Optional[str],
    root: Path = EXPECTED_DIR,
) -> Optional[Path]:
    for path in _candidates(category, runtime_key, arch, function, event, root):
        if path.exists():
            return path
    return None


def dumps(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def write_current(
    category: str,
    runtime_key: str,
    arch: str,
    function: str,
    event: Optional[str],
    value: Any,
    root: Path = EXPECTED_DIR,
) -> Path:
    path = _path(root, category, "%s-%s" % (runtime_key, arch), function, event)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(value))
    return path


def diff(expected_text: str, actual: Any, expected_name: str) -> str:
    return "".join(
        difflib.unified_diff(
            expected_text.splitlines(True),
            dumps(actual).splitlines(True),
            fromfile=expected_name,
            tofile="actual",
            n=4,
        )
    )


def _mode(values):
    return Counter(values).most_common(1)[0][0]


def _plan(
    category: str,
    effective: Dict[Tuple[str, Optional[str]], Dict[Tuple[str, str], str]],
    runtime_keys: List[str],
) -> Dict[Tuple[str, str, Optional[str]], str]:
    """Files to write for one category, as {(variant, function, event): content}.

    effective maps (function, event) to {(runtime_key, arch): content}, where
    event is None for function-level categories. Every case must resolve to its
    content afterwards, so each file written is checked against the order in
    _candidates: a file is only written where the fallback would be wrong.
    """
    levels = LEVELS[category]
    plan: Dict[Tuple[str, str, Optional[str]], str] = {}

    def variant_for(rk: str, arch: str, arches: List[str]) -> str:
        return rk if len(arches) == len(ARCHES) else "%s-%s" % (rk, arch)

    for fn in sorted({f for f, _ in effective}):
        events = sorted({e for f, e in effective if f == fn}, key=lambda e: e or "")
        func_value: Dict[Tuple[str, str], str] = {}
        default = None
        if "function" in levels:
            combos = {c for ev in events for c in effective[(fn, ev)]}
            for c in combos:
                func_value[c] = _mode(
                    [
                        effective[(fn, ev)][c]
                        for ev in events
                        if c in effective[(fn, ev)]
                    ]
                )
            default = _mode(func_value.values())
            plan[("default", fn, None)] = default
            for rk in runtime_keys:
                present = [(rk, a) for a in ARCHES if (rk, a) in func_value]
                values = {func_value[c] for c in present}
                if not present or values == {default}:
                    continue
                if len(present) == len(ARCHES) and len(values) == 1:
                    plan[(rk, fn, None)] = values.pop()
                    continue
                for rk_, a in present:
                    if func_value[(rk_, a)] != default:
                        plan[("%s-%s" % (rk_, a), fn, None)] = func_value[(rk_, a)]

        if "event" in levels:
            for ev in events:
                per = effective[(fn, ev)]
                if not per:
                    continue
                mode = _mode(per.values())
                if "function" in levels:
                    # Only needed when this event disagrees with the function default.
                    x_ev = mode if mode != default else None
                else:
                    x_ev = mode
                if x_ev is not None:
                    plan[("default", fn, ev)] = x_ev
                fallback = {
                    c: (x_ev if x_ev is not None else func_value[c]) for c in per
                }
                wrong = {c: v for c, v in per.items() if v != fallback[c]}
                for rk in runtime_keys:
                    bad = [(rk, a) for a in ARCHES if (rk, a) in wrong]
                    if not bad:
                        continue
                    present = [(rk, a) for a in ARCHES if (rk, a) in per]
                    contents = {wrong[c] for c in bad}
                    if len(contents) == 1 and len(bad) == len(present):
                        plan[(rk, fn, ev)] = contents.pop()
                    else:
                        for rk_, a in bad:
                            plan[("%s-%s" % (rk_, a), fn, ev)] = wrong[(rk_, a)]
    return plan


def dedupe(
    runtime_keys: List[str],
    root: Path = EXPECTED_DIR,
    functions: Iterable[str] = FUNCTIONS,
    events: Iterable[str] = EVENTS,
) -> None:
    """Fold per-run files into 'default' plus the fewest overrides that keep every
    case resolving to what it does today.

    Function-level categories get one "default" file per function, with a
    runtime file where a runtime differs. Event-level categories get a default
    per event, with runtime files where a runtime differs. Categories with both
    levels (requests) add a function default and only the event files that
    disagree with it. Fresh "<runtime_key>-<arch>" files from UPDATE_EXPECTED
    take part like any other file.
    """
    functions = list(functions)
    events = list(events)
    # Shared runtimes are planned through their parent, so only the parents are
    # planned. A shared runtime must resolve to its parent's content everywhere.
    planned = [rk for rk in runtime_keys if rk not in SHARED_RUNTIMES]
    for category in CATEGORIES:
        cat_dir = root / category
        if not cat_dir.exists():
            continue
        event_list = events if "event" in LEVELS[category] else [None]
        effective: Dict[Tuple[str, Optional[str]], Dict[Tuple[str, str], str]] = {}
        for fn in functions:
            for ev in event_list:
                for child, parent in SHARED_RUNTIMES.items():
                    if child not in runtime_keys:
                        continue
                    for arch in ARCHES:
                        c = resolve(category, child, arch, fn, ev, root)
                        p = resolve(category, parent, arch, fn, ev, root)
                        if (c.read_text() if c else None) != (
                            p.read_text() if p else None
                        ):
                            raise ValueError(
                                "%s %s/%s/%s differs from %s; remove %s from SHARED_RUNTIMES"
                                % (category, child, fn, ev, parent, child)
                            )
                per = {}
                for rk in planned:
                    for arch in ARCHES:
                        path = resolve(category, rk, arch, fn, ev, root)
                        if path:
                            per[(rk, arch)] = path.read_text()
                if per:
                    effective[(fn, ev)] = per
        plan = _plan(category, effective, planned)
        shutil.rmtree(cat_dir)
        for (variant, fn, ev), content in plan.items():
            path = _path(root, category, variant, fn, ev)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)


def _supported_runtime_keys() -> List[str]:
    text = (EXPECTED_DIR.parent.parent.parent / "python_versions.yaml").read_text()
    versions = re.findall(r'^\s*- version:\s*"?(\d+\.\d+)"?', text, re.M)
    return ["python" + v.replace(".", "") for v in versions]


if __name__ == "__main__":
    if sys.argv[1:] != ["dedupe"]:
        sys.exit("usage: python -m harness.snapshots dedupe")
    dedupe(_supported_runtime_keys())
    print("Deduplicated snapshots in %s" % EXPECTED_DIR)
