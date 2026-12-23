import unittest
import json

from unittest.mock import MagicMock, patch

import pytest

from datadog_lambda.xray import build_segment_payload, build_segment, send_segment, sock
from tests.utils import reset_xray_connection


class TestXRay(unittest.TestCase):
    @pytest.fixture(autouse=True)
    def _monkeypatch(self, monkeypatch):
        self.monkeypatch = monkeypatch

    def setUp(self):
        reset_xray_connection()

    def test_get_xray_host_port_empty_(self):
        result = sock._get_xray_host_port("")
        assert result is None

    def test_get_xray_host_port_invalid_value(self):
        result = sock._get_xray_host_port("myVar")
        assert result is None

    def test_get_xray_host_port_success(self):
        result = sock._get_xray_host_port("mySuperHost:1000")
        assert "mySuperHost" == result[0]
        assert 1000 == result[1]

    def test_send_segment_sampled_out(self):
        self.monkeypatch.setenv("AWS_XRAY_DAEMON_ADDRESS", "fake-agent.com:8080")
        self.monkeypatch.setenv(
            "_X_AMZN_TRACE_ID",
            "Root=1-5e272390-8c398be037738dc042009320;Parent=94ae789b969f1cc5;Sampled=0;Lineage=c6c5b1b9:0",
        )

        with patch(
            "datadog_lambda.xray.sock.send", MagicMock(return_value=None)
        ) as mock_send:
            # XRay trace won't be sampled according to the trace header.
            send_segment("my_key", {"data": "value"})
            assert not mock_send.called

    def test_send_segment_sampled(self):
        self.monkeypatch.setenv("AWS_XRAY_DAEMON_ADDRESS", "fake-agent.com:8080")
        self.monkeypatch.setenv(
            "_X_AMZN_TRACE_ID",
            "Root=1-5e272390-8c398be037738dc042009320;Parent=94ae789b969f1cc5;Sampled=1;Lineage=c6c5b1b9:0",
        )
        with patch(
            "datadog_lambda.xray.sock.send", MagicMock(return_value=None)
        ) as mock_send:
            # X-Ray trace will be sampled according to the trace header.
            send_segment("my_key", {"data": "value"})
            assert mock_send.called

    def test_build_segment_payload_ok(self):
        exected_text = '{"format": "json", "version": 1}\nmyPayload'
        assert exected_text == build_segment_payload("myPayload")

    def test_build_segment_payload_no_payload(self):
        assert build_segment_payload(None) is None

    @patch("time.time", MagicMock(return_value=1111))
    @patch(
        "datadog_lambda.xray.generate_random_id",
        MagicMock(return_value="1234abcd"),
    )
    def test_build_segment(self):
        context = {
            "trace_id": 111000111,
            "parent_id": 222000222,
        }

        value = json.dumps({"a": "aaa", "b": "bbb"})
        result = build_segment(context, "myKey", "myValue")
        jsonResult = json.loads(result)
        metadataJson = jsonResult["metadata"]

        assert "1234abcd" == jsonResult["id"]
        assert 1111 == jsonResult["start_time"]
        assert 1111 == jsonResult["end_time"]
        assert 111000111 == jsonResult["trace_id"]
        assert 222000222 == jsonResult["parent_id"]
        assert "datadog-metadata" == jsonResult["name"]
        assert "subsegment" == jsonResult["type"]
        assert "myValue" == metadataJson["datadog"]["myKey"]
