"""Read back the feature flag events the library sent to the fake agent.

ddtrace posts two kinds of events to the agent's EVP proxy, as JSON:
- Exposures, once per flag and subject, for evaluations that log them.
- Evaluation counts, aggregated by flag, result and subject.
"""

from __future__ import annotations

from typing import Dict, List

import agent_log

FLAG_CONFIG_PATH = "/api/v2/feature-flagging/config/rules-based/server"
EXPOSURES_PATH = "/evp_proxy/v2/api/v2/exposures"
EVALUATIONS_PATH = "/evp_proxy/v2/api/v2/flagevaluation"
EVP_SUBDOMAIN_HEADER = "x-datadog-evp-subdomain"


def requests_to(records: List[agent_log.Record], path: str) -> List[agent_log.Record]:
    return [r for r in records if r.is_accepted_request and r.path == path]


def all_exposures(records: List[agent_log.Record]) -> List[Dict]:
    return [
        exposure
        for request in requests_to(records, EXPOSURES_PATH)
        for exposure in agent_log.json_body(request)["exposures"]
    ]


def all_evaluation_counts(records: List[agent_log.Record]) -> List[Dict]:
    """Evaluations of the same flag, result and subject can be spread over
    several entries, if they were sent at different times."""
    return [
        evaluation
        for request in requests_to(records, EVALUATIONS_PATH)
        for evaluation in agent_log.json_body(request)["flagEvaluations"]
    ]
