"""Data Streams Monitoring with the Datadog Extension present (here the fake
agent).

With DD_DATA_STREAMS_ENABLED, the library sets a consume checkpoint for each
message in the trigger's event, continuing the pathway from the context the
message carries. The tests invoke the function with an event per supported
trigger, and check the checkpoints the library sends through the extension. Two
invocations also produce a message. One consumed a message, whose pathway the
produced message must continue. The other's trigger is one Data Streams
Monitoring doesn't support, so the produced message must start a new pathway.

Unlike for LLM Observability and Exception Replay, the wrapper doesn't flush
checkpoints at the end of an invocation: ddtrace's background thread sends them
every 10 seconds, when the sandbox isn't frozen. The function shortens that
interval, and makes every invocation run for longer than it (see dsm.py), so
each sends its own checkpoints even if Lambda runs the next in a new sandbox.
That includes the invocation that fails, which raises after the wait. These
tests don't check that checkpoints arrive if the handler returns or raises
before the interval has passed."""

from __future__ import annotations

import base64
import json
import re
import time

import pytest

import dsm_events
from conftest import load_event, run_function

FUNCTION_KEY = "dsm"
SERVICE = "integration-tests-python"
ENV = "integration-tests"
EXCHANGE_NAME = "integration-bus"  # DD_DSM_EXCHANGE_NAME
# The first ddtrace version that can tag a consume checkpoint with the exchange
EXCHANGE_TAG_VERSION = (4, 14)
# Before this ddtrace version, consume checkpoints and the botocore integration
# use separate processors, so a produced message doesn't continue the consumed
# message's pathway. Python 3.8 and 3.9 get ddtrace 3.x.
SHARED_PROCESSOR_VERSION = (4, 3)

# How long before the tests each upstream pathway started, and its message was
# produced. Long enough that neither the time the tests take nor clock skew
# matters within LATENCY_TOLERANCE.
PATHWAY_AGE_S = 2 * 24 * 3600
EDGE_AGE_S = 24 * 3600
LATENCY_TOLERANCE = 0.05
NOW_S = time.time()
# More than an invocation takes from one checkpoint to the next
SHORT_LATENCY_S = 5

DETAIL_TYPE = "integration.detail"
FAILURE_MESSAGE = "integration-dsm-failure"  # Raised by dsm.py
QUEUE_URL_PREFIX = "https://sqs.eu-west-1.amazonaws.com/123456789012/"
# The queues the invocations that produce a message send it to
PRODUCED = {"sqs-batch": "from-batch", "dynamodb": "from-dynamodb"}


def _upstream(n):
    """The hash of the checkpoint of message n's producer. The top bit is set,
    as in half of real hashes."""
    return 0xD500000000000000 + n


def _arn(service, name):
    return "arn:aws:%s:eu-west-1:123456789012:%s" % (service, name)


def _carrier(n):
    """The "_datadog" carrier message n's producer injected."""
    return {
        "x-datadog-trace-id": "666",
        "x-datadog-parent-id": "777",
        "x-datadog-sampling-priority": "1",
        dsm_events.PATHWAY_KEY: dsm_events.encode_pathway(
            _upstream(n),
            start_ms=int((NOW_S - PATHWAY_AGE_S) * 1000),
            edge_start_ms=int((NOW_S - EDGE_AGE_S) * 1000),
        ),
    }


def _b64_json(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


# Each builder makes a message with no Datadog context if n is None.


def _sqs_record(queue, n=None, body="Test message."):
    attributes = {}
    if n is not None:
        attributes["_datadog"] = {
            "dataType": "String",
            "stringValue": json.dumps(_carrier(n)),
        }
    return dict(
        load_event("sqs")["Records"][0],
        body=body,
        messageAttributes=attributes,
        eventSourceARN=_arn("sqs", queue),
    )


def _sns_message(topic, n):
    # ddtrace injects the carrier into SNS messages as binary.
    attribute = {"Type": "Binary", "Value": _b64_json(_carrier(n))}
    return dict(
        load_event("sns")["Records"][0]["Sns"],
        TopicArn=_arn("sns", topic),
        MessageAttributes={"_datadog": attribute},
    )


def _sns_event(topic, n):
    [record] = load_event("sns")["Records"]
    return {"Records": [dict(record, Sns=_sns_message(topic, n))]}


def _kinesis_record(stream, n):
    [record] = load_event("kinesis")["Records"]
    data = _b64_json({"foo": "bar", "_datadog": _carrier(n)})
    return dict(
        record,
        kinesis=dict(record["kinesis"], data=data),
        eventSourceARN=_arn("kinesis", "stream/" + stream),
    )


def _eventbridge_event(detail_type, n):
    return dict(
        load_event("eventbridge-custom"),
        **{"detail-type": detail_type, "detail": {"_datadog": _carrier(n)}},
    )


EVENTS = {
    "sqs": {"Records": [_sqs_record("plain", 1)]},
    "sqs-no-context": {"Records": [_sqs_record("no-context")]},
    "sqs-batch": {
        "Records": [_sqs_record("batch", 2), _sqs_record("batch", 3)],
    },
    "sns": _sns_event("topic", 4),
    "sns-sqs": {
        "Records": [_sqs_record("from-sns", body=json.dumps(_sns_message("topic", 5)))]
    },
    "kinesis-batch": {
        "Records": [_kinesis_record("stream", 6), _kinesis_record("stream", 7)]
    },
    "eventbridge": _eventbridge_event(DETAIL_TYPE, 8),
    "eventbridge-sqs": {
        "Records": [
            _sqs_record(
                "from-eventbridge",
                body=json.dumps(_eventbridge_event("other.detail", 9)),
            )
        ]
    },
    "error": {"Records": [_sqs_record("failing", 10)], "fail": True},
    # A trigger Data Streams Monitoring doesn't support. It comes after the others
    # so that a pathway one of them left behind can affect its produced message.
    "dynamodb": load_event("dynamodb"),
}
for _label, _queue in PRODUCED.items():
    EVENTS[_label]["produce_to"] = QUEUE_URL_PREFIX + _queue

# The consume checkpoints each event must lead to: (type, topic, parent hash)
CONSUMED = {
    "sqs": [("sqs", _arn("sqs", "plain"), _upstream(1))],
    # Starts a new pathway
    "sqs-no-context": [("sqs", _arn("sqs", "no-context"), 0)],
    "sqs-batch": [
        ("sqs", _arn("sqs", "batch"), _upstream(2)),
        ("sqs", _arn("sqs", "batch"), _upstream(3)),
    ],
    "sns": [("sns", _arn("sns", "topic"), _upstream(4))],
    # Consumed from the queue, not from the topic or bus that feeds it
    "sns-sqs": [("sqs", _arn("sqs", "from-sns"), _upstream(5))],
    "kinesis-batch": [
        ("kinesis", _arn("kinesis", "stream/stream"), _upstream(6)),
        ("kinesis", _arn("kinesis", "stream/stream"), _upstream(7)),
    ],
    "eventbridge": [("eventbridge", DETAIL_TYPE, _upstream(8))],
    "eventbridge-sqs": [("sqs", _arn("sqs", "from-eventbridge"), _upstream(9))],
    # Consumed before the handler runs, and sent before it raises
    "error": [("sqs", _arn("sqs", "failing"), _upstream(10))],
}


def _tag(checkpoint, name):
    """The value of the checkpoint's only tag with this name."""
    [value] = [
        value
        for tag in checkpoint.tags
        for key, _, value in [tag.partition(":")]
        if key == name
    ]
    return value


def _consumed(records):
    """Every consume checkpoint, by (type, topic, parent hash)."""
    return [
        ((_tag(c, "type"), _tag(c, "topic"), c.parent_hash), c)
        for c in dsm_events.all_checkpoints(records)
        if "direction:in" in c.tags
    ]


def _produced(records):
    return [c for c in dsm_events.all_checkpoints(records) if "direction:out" in c.tags]


def _missing(records):
    """The expected checkpoints that haven't arrived, by event label."""
    consumed = {key for key, _ in _consumed(records)}
    produced = {_tag(c, "topic") for c in _produced(records)}
    return [
        (label, key)
        for label, keys in CONSUMED.items()
        for key in keys
        if key not in consumed
    ] + [
        (label, "produced", queue)
        for label, queue in PRODUCED.items()
        if queue not in produced
    ]


def _consume_checkpoint(run, expected):
    [checkpoint] = [c for key, c in _consumed(run.records) if key == expected]
    return checkpoint


def _produce_checkpoint(run, label):
    queue = PRODUCED[label]
    [checkpoint] = [c for c in _produced(run.records) if _tag(c, "topic") == queue]
    assert checkpoint.tags == {"direction:out", "type:sqs", "topic:" + queue}
    return checkpoint


def _ddtrace_version(run):
    """The major and minor version of ddtrace in the deployed layer."""
    [request, *_] = dsm_events.stats_requests(run.records)
    version = dsm_events.decode_stats(request)["TracerVersion"]
    return tuple(int(n) for n in re.findall(r"\d+", version)[:2])


@pytest.fixture(scope="module")
def run(settings):
    def ready(records, invocations):
        return not _missing(records)

    return run_function(
        settings,
        FUNCTION_KEY,
        EVENTS,
        ready,
        expected_errors={"error": "ValueError"},
        missing=lambda records, invocations: _missing(records),
    )


# Consuming


@pytest.mark.parametrize("label", CONSUMED)
def test_consume_checkpoints(run, label):
    for expected in CONSUMED[label]:
        checkpoint = _consume_checkpoint(run, expected)
        event_type, topic, _ = expected
        tags = {"direction:in", "type:" + event_type, "topic:" + topic}
        # test_eventbridge_exchange_tag checks the exchange tag.
        assert {t for t in checkpoint.tags if not t.startswith("exchange:")} == tags


@pytest.mark.parametrize("label", CONSUMED)
def test_consume_latency(run, label):
    for expected in CONSUMED[label]:
        checkpoint = _consume_checkpoint(run, expected)
        # One value each: one message per checkpoint
        [pathway] = checkpoint.pathway_latency
        [edge] = checkpoint.edge_latency
        if expected[2] == 0:
            # A new pathway starts when the message is consumed.
            assert pathway < SHORT_LATENCY_S
            assert edge < SHORT_LATENCY_S
        else:
            assert pathway == pytest.approx(PATHWAY_AGE_S, rel=LATENCY_TOLERANCE)
            assert edge == pytest.approx(EDGE_AGE_S, rel=LATENCY_TOLERANCE)


def test_no_other_consume_checkpoints(run):
    # One per message, and none for the DynamoDB event
    expected = [key for keys in CONSUMED.values() for key in keys]
    assert sorted(key for key, _ in _consumed(run.records)) == sorted(expected)


def test_eventbridge_exchange_tag(run):
    exchange_tags = {
        (_tag(c, "type"), tag)
        for _, c in _consumed(run.records)
        for tag in c.tags
        if tag.startswith("exchange:")
    }
    if _ddtrace_version(run) >= EXCHANGE_TAG_VERSION:
        assert exchange_tags == {("eventbridge", "exchange:" + EXCHANGE_NAME)}
    else:
        assert not exchange_tags


# Producing


def test_produce_continues_consumed_pathway(run):
    # After a batch, the pathway continues from its first message, whose trace
    # context also becomes the invocation's.
    consumed = _consume_checkpoint(run, CONSUMED["sqs-batch"][0])
    produced = _produce_checkpoint(run, "sqs-batch")
    if produced.parent_hash == 0 and _ddtrace_version(run) < SHARED_PROCESSOR_VERSION:
        pytest.xfail("ddtrace < 4.3 starts a new pathway for produced messages")
    assert produced.parent_hash == consumed.hash
    # Since the upstream pathway started, and since the message was consumed
    [pathway] = produced.pathway_latency
    [edge] = produced.edge_latency
    assert pathway == pytest.approx(PATHWAY_AGE_S, rel=LATENCY_TOLERANCE)
    assert edge < SHORT_LATENCY_S


def test_pathway_injected_into_produced_message(run):
    response = run.invocations["sqs-batch"].response
    produced = _produce_checkpoint(run, "sqs-batch")
    pathway_hash, start_ms, edge_start_ms = dsm_events.decode_pathway(
        response["injected"][dsm_events.PATHWAY_KEY]
    )
    assert pathway_hash == produced.hash
    # The next consumer measures its latencies from these: since the upstream
    # pathway started, and since this message was produced.
    before_ms, after_ms = response["sent_between_ms"]
    assert before_ms <= edge_start_ms <= after_ms
    if produced.parent_hash == 0 and _ddtrace_version(run) < SHARED_PROCESSOR_VERSION:
        # A new pathway: see test_produce_continues_consumed_pathway.
        assert before_ms <= start_ms <= after_ms
    else:
        # To within the rounding to whole milliseconds
        assert start_ms / 1000 == pytest.approx(NOW_S - PATHWAY_AGE_S, abs=0.01)


def test_produce_without_consume_starts_new_pathway(run):
    response = run.invocations["dynamodb"].response
    produced = _produce_checkpoint(run, "dynamodb")
    pathway_hash, start_ms, edge_start_ms = dsm_events.decode_pathway(
        response["injected"][dsm_events.PATHWAY_KEY]
    )
    assert pathway_hash == produced.hash
    before_ms, after_ms = response["sent_between_ms"]
    assert before_ms <= edge_start_ms <= after_ms
    [pathway] = produced.pathway_latency
    [edge] = produced.edge_latency
    earlier = {c.hash for _, c in _consumed(run.records)}
    if (
        produced.parent_hash in earlier
        and _ddtrace_version(run) >= SHARED_PROCESSOR_VERSION
    ):
        # A known bug: ddtrace keeps the current pathway in a thread-local, which
        # nothing resets between invocations. Remove this when it's fixed.
        pytest.xfail("continues the pathway of an earlier invocation's message")
    assert produced.parent_hash == 0
    assert pathway < SHORT_LATENCY_S
    assert edge < SHORT_LATENCY_S
    assert before_ms <= start_ms <= edge_start_ms
    # In a new sandbox there is no earlier pathway to continue. Lambda can
    # replace a sandbox at any time, which isn't a failure.
    if response["sandbox_id"] not in {
        run.invocations[label].response.get("sandbox_id") for label in CONSUMED
    }:
        pytest.skip("Lambda didn't reuse the sandbox")


def test_no_other_produce_checkpoints(run):
    topics = [_tag(c, "topic") for c in _produced(run.records)]
    assert sorted(topics) == sorted(PRODUCED.values())


# Payload and logs


def test_stats_tagged_with_service(run):
    for request in dsm_events.stats_requests(run.records):
        payload = dsm_events.decode_stats(request)
        assert payload["Service"] == SERVICE
        assert payload["Env"] == ENV
        assert payload["Lang"] == "python"


def test_no_unexpected_errors_logged(run):
    # Only the Lambda runtime's entry for the failing invocation's error, which
    # starts with its type and message, is expected.
    response = run.invocations["error"].response
    assert response["errorType"] == "ValueError"
    assert response["errorMessage"] == FAILURE_MESSAGE
    runtime_error = "[ERROR] %s: %s" % (response["errorType"], response["errorMessage"])
    errors = [
        line
        for line in run.log_lines
        if "[ERROR]" in line and not line.startswith(runtime_error)
    ]
    assert not errors
