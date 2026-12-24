import http.server
import pytest
import os
import subprocess
import sys
import threading

from unittest.mock import patch, MagicMock, call

from datadog_lambda.patch import _patch_http, _ensure_patch_requests
from datadog_lambda.constants import TraceHeader

from ddtrace.contrib.internal.requests.patch import unpatch as unpatch_requests


@pytest.fixture(scope="module", autouse=True)
def reset_patches():
    unpatch_requests()


@pytest.fixture
def local_server():
    """Local HTTP server that records the headers of each request it receives,
    so the tests don't depend on reaching an external host."""
    received_headers = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            received_headers.append(dict(self.headers))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    server.received_headers = received_headers
    yield server
    server.shutdown()
    server.server_close()
    thread.join()


class TestPatchHTTPClients:
    @pytest.fixture(autouse=True)
    def server(self, local_server, monkeypatch):
        self.server = local_server
        self.host, self.port = local_server.server_address
        self.url = "http://{}:{}/".format(self.host, self.port)
        monkeypatch.setenv("no_proxy", self.host)

    @pytest.fixture(autouse=True)
    def mock_get_dd_trace_context(self):
        with patch("datadog_lambda.patch.get_dd_trace_context") as mock:
            mock.return_value = {
                TraceHeader.TRACE_ID: "123",
                TraceHeader.PARENT_ID: "321",
                TraceHeader.SAMPLING_PRIORITY: "2",
            }
            self.mock_get_dd_trace_context = mock
            yield

    def test_patch_http(self):
        _patch_http()
        from http.client import HTTPConnection

        conn = HTTPConnection(self.host, self.port)
        conn.request("GET", "/")
        conn.getresponse()

        self.mock_get_dd_trace_context.assert_called()
        (received,) = self.server.received_headers
        assert received[TraceHeader.TRACE_ID] == "123"
        assert received[TraceHeader.PARENT_ID] == "321"
        assert received[TraceHeader.SAMPLING_PRIORITY] == "2"

    def test_patch_http_dict_headers(self):
        _patch_http()
        from http.client import HTTPConnection

        headers = MagicMock(spec=dict)
        headers["fake-header"] = "fake-value"

        conn = HTTPConnection(self.host, self.port)
        conn.request("GET", "/", headers=headers)
        conn.getresponse()

        self.mock_get_dd_trace_context.assert_called()
        headers.update.assert_called()

    def test_patch_http_dict_like_headers(self):
        _patch_http()
        from http.client import HTTPConnection
        from collections.abc import MutableMapping

        headers = MagicMock(spec=MutableMapping)
        headers["fake-header"] = "fake-value"

        conn = HTTPConnection(self.host, self.port)
        conn.request("GET", "/", headers=headers)
        conn.getresponse()

        self.mock_get_dd_trace_context.assert_called()
        headers.update.assert_called()

    def test_patch_requests(self):
        _ensure_patch_requests()
        import requests

        r = requests.get(self.url)
        self.mock_get_dd_trace_context.assert_called()
        assert r.request.headers[TraceHeader.TRACE_ID] == "123"
        assert r.request.headers[TraceHeader.PARENT_ID] == "321"
        assert r.request.headers[TraceHeader.SAMPLING_PRIORITY] == "2"
        (received,) = self.server.received_headers
        assert received[TraceHeader.TRACE_ID] == "123"

    def test_patch_requests_with_headers(self):
        _ensure_patch_requests()
        import requests

        r = requests.get(self.url, headers={"key": "value"})
        self.mock_get_dd_trace_context.assert_called()
        assert r.request.headers["key"] == "value"
        assert r.request.headers[TraceHeader.TRACE_ID] == "123"
        assert r.request.headers[TraceHeader.PARENT_ID] == "321"
        assert r.request.headers[TraceHeader.SAMPLING_PRIORITY] == "2"
        (received,) = self.server.received_headers
        assert received[TraceHeader.TRACE_ID] == "123"

    def test_patch_requests_with_headers_none(self):
        _ensure_patch_requests()
        import requests

        r = requests.get(self.url, headers=None)
        self.mock_get_dd_trace_context.assert_called()
        assert r.request.headers[TraceHeader.TRACE_ID] == "123"
        assert r.request.headers[TraceHeader.PARENT_ID] == "321"
        assert r.request.headers[TraceHeader.SAMPLING_PRIORITY] == "2"
        (received,) = self.server.received_headers
        assert received[TraceHeader.TRACE_ID] == "123"


@patch("datadog_lambda.patch.patch_all_dd")
@patch("datadog_lambda.patch.config")
def test_patch_all_disables_ci_visibility_integrations(mock_config, mock_patch_all_dd):
    from datadog_lambda.patch import patch_all

    mock_config.trace_enabled = True
    mock_config.integration_test = False
    mock_config.sca_enabled = False
    patch_all()

    mock_patch_all_dd.assert_called_once_with(unittest=False, selenium=False)


@pytest.mark.parametrize("failure", [None, "import", "start", "post_preload"])
@patch("datadog_lambda.config.Config.sca_enabled", True)
@patch("datadog_lambda.patch.patch_all_dd")
@patch("datadog_lambda.patch.patch_dd")
def test_sca_startup(mock_patch_dd, mock_patch_all_dd, monkeypatch, failure):
    from datadog_lambda.patch import patch_all

    product = MagicMock()
    if failure == "import":
        product = None
    elif failure:
        getattr(product, failure).side_effect = RuntimeError("SCA startup failed")
    monkeypatch.setitem(sys.modules, "ddtrace.internal.sca.product", product)
    monkeypatch.delenv("DD_TRACE_AWS_LAMBDA_ENABLED", raising=False)

    patch_all()

    if failure is None:
        assert product.mock_calls == [call.start(), call.post_preload()]
    mock_patch_all_dd.assert_called_once_with(
        unittest=False, selenium=False, aws_lambda=False
    )
    mock_patch_dd.assert_called_once_with(raise_errors=False, aws_lambda=True)


@pytest.mark.parametrize("trace_enabled", ["true", "false"])
@pytest.mark.parametrize("lambda_enabled", ["true", "false"])
def test_sca_starts_before_handler_import(
    tmp_path, monkeypatch, trace_enabled, lambda_enabled
):
    (tmp_path / "startup_handler.py").write_text(
        "from ddtrace.internal.sca.product import ready\n"
        "def handler(event, context):\n"
        "    return {}\n"
    )
    code = """
import os
import sys
from types import ModuleType

product = ModuleType("ddtrace.internal.sca.product")
product.ready = False
product.start = lambda: None
product.post_preload = lambda: setattr(product, "ready", True)
sys.modules[product.__name__] = product

import datadog_lambda.handler as handler

assert handler.handler_module.ready
expected_patch = os.environ["DD_TRACE_ENABLED"] == "true" and os.environ["DD_TRACE_AWS_LAMBDA_ENABLED"] == "true"
assert bool(getattr(handler.handler_module, "_datadog_patch", False)) == expected_patch
"""
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([str(tmp_path), os.getcwd()]))
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "sca-startup-test")
    monkeypatch.setenv("DD_LAMBDA_HANDLER", "startup_handler.handler")
    monkeypatch.setenv("DD_APPSEC_ENABLED", "false")
    monkeypatch.setenv("DD_APPSEC_SCA_ENABLED", "true")
    monkeypatch.setenv("DD_TRACE_ENABLED", trace_enabled)
    monkeypatch.setenv("DD_TRACE_AWS_LAMBDA_ENABLED", lambda_enabled)
    subprocess.run([sys.executable, "-c", code], check=True, timeout=30)
