import logging
import re
import urllib.parse
from copy import deepcopy
from typing import Any, Dict, List, Optional, Union

from ddtrace import __version__ as ddtrace_version
from ddtrace.contrib.internal.trace_utils import _get_request_header_client_ip
from ddtrace.internal import core
from ddtrace.internal.utils import get_blocked
from ddtrace.internal.utils import http as http_utils
from ddtrace.trace import Span

from datadog_lambda.trigger import (
    EventSubtypes,
    EventTypes,
    _EventSource,
    _http_event_types,
)

logger = logging.getLogger(__name__)


def _supports_repeated_headers(version: str) -> bool:
    """Whether this ddtrace version accepts lists of request header values."""
    match = re.match(r"(\d+)\.(\d+)", version)
    return bool(match) and (int(match[1]), int(match[2])) >= (4, 20)


_REPEATED_HEADERS_SUPPORTED = _supports_repeated_headers(ddtrace_version)


def _to_single_value_headers(headers: Dict[str, List[str]]) -> Dict[str, str]:
    """
    Convert multi-value headers to single-value headers.
    If a header has multiple values, join them with commas, or with semicolons
    for the Cookie header (RFC 9113, section 8.2.3).
    """
    single_value_headers = {}
    for key, values in headers.items():
        separator = "; " if key.lower() == "cookie" else ", "
        single_value_headers[key] = separator.join(values)
    return single_value_headers


def _add_repeated_headers(
    headers: Optional[Dict[str, str]],
    multi_value_headers: Optional[Dict[str, List[str]]],
) -> Dict[str, Union[str, List[str]]]:
    """
    Replace the value of repeated headers with the list of their values, so that
    AppSec inspects each of them like the customer's handler receives them.
    """
    repeated_headers = {
        key: values
        for key, values in (multi_value_headers or {}).items()
        if isinstance(values, list) and len(values) > 1
    }
    return {**(headers or {}), **repeated_headers}


def _get_payload_v2_headers(event: Dict[str, Any]) -> Dict[str, str]:
    """
    Get the request headers of a payload format 2.0 event, including its cookies.
    HTTP APIs only send cookies in a list, function URLs also send them in the
    headers. Return a copy, since the event is also passed to the customer's handler.
    """
    headers = dict(event.get("headers") or {})
    cookies = event.get("cookies")
    if cookies:
        headers["cookie"] = "; ".join(cookies)
    return headers


def _decode_alb_query(query: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """
    Decode the query parameters of an ALB event. Unlike API Gateway and function
    URLs, ALB sends them URL-encoded.
    """
    if not query:
        return query
    decode = urllib.parse.unquote_plus
    decoded: Dict[str, Any] = {}
    for encoded_name, value in query.items():
        name = decode(encoded_name)
        values = value if isinstance(value, list) else [value]
        values = [decode(v) if isinstance(v, str) else v for v in values]
        if name in decoded:
            # Names that only differ by their encoding: keep the values of each
            previous = decoded[name]
            decoded[name] = (
                previous if isinstance(previous, list) else [previous]
            ) + values
        else:
            decoded[name] = values if isinstance(value, list) else values[0]
    return decoded


def _merge_single_and_multi_value_headers(
    single_value_headers: Dict[str, str],
    multi_value_headers: Dict[str, List[str]],
):
    """
    Merge single-value headers with multi-value headers.
    If a header exists in both, we merge them removing duplicates
    """
    merged_headers = deepcopy(multi_value_headers)
    for key, value in single_value_headers.items():
        if key not in merged_headers:
            merged_headers[key] = [value]
        elif value not in merged_headers[key]:
            merged_headers[key].append(value)
    return _to_single_value_headers(merged_headers)


def asm_set_context(event_source: _EventSource):
    """Add asm specific items to the ExecutionContext.

    This allows the AppSecSpanProcessor to know information about the event
    at the moment the span is created and skip it when not relevant.
    """

    if event_source.event_type not in _http_event_types:
        core.set_item("appsec_skip_next_lambda_event", True)


def asm_start_request(
    span: Span,
    event: Dict[str, Any],
    event_source: _EventSource,
    trigger_tags: Dict[str, str],
):
    if event_source.event_type not in _http_event_types:
        return

    request_headers: Dict[str, Union[str, List[str]]] = {}
    peer_ip: Optional[str] = None
    request_path_parameters: Optional[Dict[str, Any]] = None
    route: Optional[str] = None

    if event_source.event_type == EventTypes.ALB:
        raw_uri = event.get("path")

        if event_source.subtype == EventSubtypes.ALB:
            request_headers = event.get("headers", {})
            parsed_query = _decode_alb_query(event.get("queryStringParameters"))
        if event_source.subtype == EventSubtypes.ALB_MULTI_VALUE_HEADERS:
            request_headers = _to_single_value_headers(
                event.get("multiValueHeaders", {})
            )
            parsed_query = _decode_alb_query(
                event.get("multiValueQueryStringParameters")
            )

    elif event_source.event_type == EventTypes.LAMBDA_FUNCTION_URL:
        request_headers = _get_payload_v2_headers(event)
        peer_ip = event.get("requestContext", {}).get("http", {}).get("sourceIp")
        raw_uri = event.get("rawPath")
        parsed_query = event.get("queryStringParameters")

    elif event_source.event_type == EventTypes.API_GATEWAY:
        request_context = event.get("requestContext", {})
        request_path_parameters = event.get("pathParameters")
        route = trigger_tags.get("http.route")

        if event_source.subtype == EventSubtypes.API_GATEWAY:
            request_headers = event.get("headers", {})
            peer_ip = request_context.get("identity", {}).get("sourceIp")
            raw_uri = event.get("path")
            parsed_query = event.get("multiValueQueryStringParameters")

        elif event_source.subtype == EventSubtypes.HTTP_API:
            request_headers = _get_payload_v2_headers(event)
            peer_ip = request_context.get("http", {}).get("sourceIp")
            raw_uri = event.get("rawPath")
            parsed_query = event.get("queryStringParameters")

        elif event_source.subtype == EventSubtypes.WEBSOCKET:
            request_headers = _to_single_value_headers(
                event.get("multiValueHeaders", {})
            )
            peer_ip = request_context.get("identity", {}).get("sourceIp")
            raw_uri = event.get("path")
            parsed_query = event.get("multiValueQueryStringParameters")

        else:
            return

    else:
        return

    body = event.get("body")
    is_base64_encoded = event.get("isBase64Encoded", False)

    request_ip = _get_request_header_client_ip(request_headers, peer_ip, True)
    if request_ip is not None:
        span.set_tag("http.client_ip", request_ip)
        span.set_tag("network.client.ip", request_ip)

    if _REPEATED_HEADERS_SUPPORTED:
        request_headers = _add_repeated_headers(
            request_headers, event.get("multiValueHeaders")
        )

    # Encode the parsed query and append it to reconstruct the original raw URI expected by AppSec.
    if parsed_query:
        try:
            encoded_query = urllib.parse.urlencode(parsed_query, doseq=True)
            raw_uri = (raw_uri or "") + "?" + encoded_query
        except Exception:
            pass

    core.dispatch(
        # The matching listener is registered in ddtrace.appsec._handlers
        "aws_lambda.start_request",
        (
            span,
            request_headers,
            request_ip,
            body,
            is_base64_encoded,
            raw_uri,
            route,
            trigger_tags.get("http.method"),
            parsed_query,
            request_path_parameters,
        ),
    )


def asm_start_response(
    span: Span,
    status_code: str,
    event_source: _EventSource,
    response: Union[Dict[str, Any], str, None],
):
    if event_source.event_type not in _http_event_types:
        return

    if isinstance(response, dict) and (
        "headers" in response or "multiValueHeaders" in response
    ):
        headers = response.get("headers", {})
        multi_value_request_headers = response.get("multiValueHeaders")
        if isinstance(multi_value_request_headers, dict) and isinstance(headers, dict):
            response_headers = _merge_single_and_multi_value_headers(
                headers, multi_value_request_headers
            )
        elif isinstance(headers, dict):
            response_headers = headers
        else:
            response_headers = {
                "content-type": "application/json",
            }
    else:
        response_headers = {
            "content-type": "application/json",
        }

    core.dispatch(
        # The matching listener is registered in ddtrace.appsec._handlers
        "aws_lambda.start_response",
        (
            span,
            status_code,
            response_headers,
        ),
    )

    if isinstance(response, dict) and "statusCode" in response:
        body = response.get("body")
    else:
        body = response

    core.dispatch(
        # The matching listener is registered in ddtrace.appsec._handlers
        "aws_lambda.parse_body",
        (body,),
    )


def get_asm_blocked_response(
    event_source: _EventSource,
) -> Optional[Dict[str, Any]]:
    """Get the blocked response for the given event source."""
    if event_source.event_type not in _http_event_types:
        return None

    blocked = get_blocked()
    if not blocked:
        return None

    desired_type = blocked.get("type", "auto")
    if desired_type == "none":
        content_type = "text/plain; charset=utf-8"
        content = ""
    else:
        content_type = blocked.get("content-type", "application/json")
        content = http_utils._get_blocked_template(
            content_type, blocked.get("block_id", "default")
        )

    response = {
        "statusCode": blocked.get("status_code", 403),
        "body": content,
        "isBase64Encoded": False,
    }

    needs_multi_value_headers = event_source.equals(
        EventTypes.ALB, EventSubtypes.ALB_MULTI_VALUE_HEADERS
    )

    if needs_multi_value_headers:
        response["multiValueHeaders"] = {
            "content-type": [content_type],
        }
        if "location" in blocked:
            response["multiValueHeaders"]["location"] = [blocked["location"]]
    else:
        response["headers"] = {
            "content-type": content_type,
        }
        if "location" in blocked:
            response["headers"]["location"] = blocked["location"]

    return response
