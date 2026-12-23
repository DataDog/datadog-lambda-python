import http.server
import os
import threading

from unittest.mock import patch

import pytest

from datadog_lambda.extension import (
    is_extension_present,
    flush_extension,
    should_use_extension,
)


class MockServer(threading.Thread):
    def __init__(self):
        super().__init__()
        self.daemon = True
        self.raises = False
        self.called = False

        class handler(http.server.BaseHTTPRequestHandler):
            def do_POST(sf):
                self.called = True
                sf.send_response(500 if self.raises else 200)
                sf.end_headers()

            do_GET = do_POST

        self.server = http.server.HTTPServer(("127.0.0.1", 8124), handler)

    def run(self):
        self.server.serve_forever()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.join(timeout=0)


class TestLambdaExtension:
    @pytest.fixture(autouse=True)
    def mock_server(self):
        self.server = MockServer()
        self.server.start()
        yield
        self.server.stop()

    @patch("datadog_lambda.extension.EXTENSION_PATH", os.path.abspath(__file__))
    def test_is_extension_running_true(self):
        assert is_extension_present()

    def test_is_extension_running_file_not_found(self):
        assert not is_extension_present()
        assert not self.server.called

    @patch("datadog_lambda.extension.EXTENSION_PATH", os.path.abspath(__file__))
    def test_flush_ok(self):
        assert flush_extension()
        assert self.server.called

    @patch("datadog_lambda.extension.EXTENSION_PATH", os.path.abspath(__file__))
    def test_flush_not_ok(self):
        self.server.raises = True
        assert not flush_extension()
        assert self.server.called
