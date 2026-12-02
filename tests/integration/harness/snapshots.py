"""Structured snapshots of spans, outgoing requests, metrics, and other log lines.

Each invocation's output is normalized (only values that legitimately change
between runs are replaced with placeholders), then compared with a checked-in
JSON file. Unlike the old line-sorted text snapshots, span parent links are
kept (as labels), and every tag and header is compared.

Layout: expected/<category>/<variant>/<function>/<event>.json, where variant is
the most specific of "<runtime_key>-<arch>", "<runtime_key>", "default" that
exists. `UPDATE_EXPECTED=true` writes "<runtime_key>-<arch>" files for the
current run; `python -m harness.snapshots dedupe` (from tests/integration)
folds them into "default" plus overrides only where output really differs.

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

EXPECTED_DIR = Path(__file__).resolve().parent.parent / "expected"
CATEGORIES = ("spans", "requests", "metrics", "logs")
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


def _versions(value: str) -> str:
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
# Other log lines
# --------------------------------------------------------------------------

# Lines written by the Lambda platform, not by the library or the function.
_PLATFORM_LINE_RES = [
    re.compile(p)
    for p in (
        r"^INIT_START ",
        r"^INIT_REPORT ",
        r"^EXTENSION\s",
        r"^TELEMETRY\s",
        r"init complete at epoch",  # preview runtimes
        r"main started at epoch",  # preview runtimes
        r"\[tls-profile\]",  # preview runtimes
    )
]
_ISO_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?")
_HEX_ADDR_RE = re.compile(r"\b0x[0-9a-f]{6,}\b")


def normalize_log_lines(lines: Iterable[str], ctx: Context) -> List[str]:
    """Lines the parser did not recognize (warnings, prints, unparseable output),
    minus platform lines, with timestamps and memory addresses replaced."""
    out = []
    for line in lines:
        if any(r.search(line) for r in _PLATFORM_LINE_RES):
            continue
        line = _HEX_ADDR_RE.sub("<addr>", _ISO_TS_RE.sub("<timestamp>", line))
        out.append(_sub_literals(line.rstrip(), ctx))
    return sorted(out)


# --------------------------------------------------------------------------
# Files
# --------------------------------------------------------------------------


def variants(runtime_key: str, arch: str) -> List[str]:
    """Lookup order, most specific first."""
    return ["%s-%s" % (runtime_key, arch), runtime_key, "default"]


def _path(root: Path, category: str, variant: str, function: str, event: str) -> Path:
    return root / category / variant / function / (event + ".json")


def resolve(
    category: str,
    runtime_key: str,
    arch: str,
    function: str,
    event: str,
    root: Path = EXPECTED_DIR,
) -> Optional[Path]:
    for variant in variants(runtime_key, arch):
        path = _path(root, category, variant, function, event)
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
    event: str,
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


def dedupe(runtime_keys: List[str], root: Path = EXPECTED_DIR) -> None:
    """Fold per-run files into 'default' plus overrides that really differ.

    For every runtime/arch combination, the effective snapshot is whatever
    resolve() finds today (fresh "<runtime_key>-<arch>" files win). The most
    common one becomes "default"; a runtime gets a "<runtime_key>" file when
    both arches agree on something else, or "<runtime_key>-<arch>" files when
    the arches differ.
    """
    for category in CATEGORIES:
        cat_dir = root / category
        if not cat_dir.exists():
            continue
        cases = sorted({(p.parent.name, p.stem) for p in cat_dir.glob("*/*/*.json")})
        plans = {}
        for function, event in cases:
            effective = {}
            for rk in runtime_keys:
                for arch in ARCHES:
                    path = resolve(category, rk, arch, function, event, root)
                    if path:
                        effective[(rk, arch)] = path.read_text()
            if not effective:
                continue
            default = Counter(effective.values()).most_common(1)[0][0]
            files = {"default": default}
            for rk in runtime_keys:
                per_arch = {
                    a: effective[(rk, a)] for a in ARCHES if (rk, a) in effective
                }
                if not per_arch:
                    continue
                if len(set(per_arch.values())) == 1:
                    content = next(iter(per_arch.values()))
                    if content != default:
                        files[rk] = content
                else:
                    for arch, content in per_arch.items():
                        if content != default:
                            files["%s-%s" % (rk, arch)] = content
            plans[(function, event)] = files

        shutil.rmtree(cat_dir)
        for (function, event), files in plans.items():
            for variant, content in files.items():
                path = _path(root, category, variant, function, event)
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
