"""Read back the LLM Observability data the library sent to the fake agent.

ddtrace sends LLM Observability spans one of two ways, depending on its version:
- ddtrace 3.x posts them to the agent's EVP proxy (/evp_proxy/v2/api/v2/llmobs).
- ddtrace 4.x attaches each one to its APM span (meta_struct "_llmobs") and
  sends it with the trace, which the agent forwards.
all_spans() reads both into the same shape, so the tests don't depend on the
version. Evaluation metrics go through the EVP proxy in both.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass
from typing import Dict, List

import agent_log

SPANS_PATH = "/evp_proxy/v2/api/v2/llmobs"
EVAL_METRIC_PATHS = (
    "/evp_proxy/v2/api/intake/llm-obs/v1/eval-metric",
    "/evp_proxy/v2/api/intake/llm-obs/v2/eval-metric",
)
EVP_SUBDOMAIN_HEADER = "x-datadog-evp-subdomain"


@dataclass
class Span:
    name: str
    kind: str
    span_id: str
    parent_id: str  # "undefined" for a root span
    trace_id: str  # the LLM Observability trace ID
    ml_app: str
    meta: Dict
    metrics: Dict
    tags: Dict[str, str]


def _json_body(record: agent_log.Record):
    if record.fields.get("truncated"):
        raise ValueError(
            "request to %s was cut off after %d bytes (client closed the "
            "connection)" % (record.path, len(record.body))
        )
    body = record.body
    encoding = record.fields.get("headers", {}).get("content-encoding") or ""
    if encoding.lower() == "gzip":
        body = gzip.decompress(body)
    return json.loads(body)


def _tags(tags) -> Dict[str, str]:
    if isinstance(tags, dict):
        return {k: str(v) for k, v in tags.items()}
    return {k: v for tag in tags for k, _, v in [tag.partition(":")]}


def _span(event: Dict, span_id: str) -> Span:
    tags = _tags(event.get("tags", {}))
    return Span(
        name=event["name"],
        kind=event["meta"]["span"]["kind"],
        span_id=span_id,
        parent_id=str(event["parent_id"]),
        trace_id=event["trace_id"],
        ml_app=event.get("ml_app") or tags.get("ml_app", ""),
        meta=event["meta"],
        metrics=event.get("metrics", {}),
        tags=tags,
    )


def span_requests(records: List[agent_log.Record]) -> List[agent_log.Record]:
    return [r for r in records if r.is_accepted_request and r.path == SPANS_PATH]


def eval_metric_requests(records: List[agent_log.Record]) -> List[agent_log.Record]:
    return [r for r in records if r.is_accepted_request and r.path in EVAL_METRIC_PATHS]


def all_spans(records: List[agent_log.Record]) -> List[Span]:
    spans = []
    for request in span_requests(records):
        for payload in _json_body(request):
            for event in payload["spans"]:
                spans.append(_span(event, str(event["span_id"])))
    for trace in agent_log.all_traces(records):
        for apm_span in trace:
            event = agent_log.decode_meta_struct(apm_span, "_llmobs")
            if event:
                spans.append(_span(event, str(apm_span["span_id"])))
    return spans


def all_evaluations(records: List[agent_log.Record]) -> List[Dict]:
    return [
        metric
        for request in eval_metric_requests(records)
        for metric in _json_body(request)["data"]["attributes"]["metrics"]
    ]
