import time

from sys import modules, meta_path
from unittest.mock import MagicMock

import pytest

import datadog_lambda.cold_start as cold_start
import datadog_lambda.wrapper as wrapper

from tests.utils import get_mock_context


class TestColdStartTracingSetup:
    def test_is_managed_instances_mode_when_set(self, monkeypatch):
        monkeypatch.setenv("AWS_LAMBDA_INITIALIZATION_TYPE", "lambda-managed-instances")
        assert cold_start.is_managed_instances_mode()

    def test_is_not_managed_instances_mode_when_not_set(self, monkeypatch):
        monkeypatch.delenv("AWS_LAMBDA_INITIALIZATION_TYPE", raising=False)
        assert not cold_start.is_managed_instances_mode()

    def test_is_not_managed_instances_mode_with_different_value(self, monkeypatch):
        monkeypatch.setenv("AWS_LAMBDA_INITIALIZATION_TYPE", "on-demand")
        assert not cold_start.is_managed_instances_mode()

    def test_initialize_cold_start_tracing_skips_in_managed_instances(
        self, monkeypatch
    ):
        # Set managed instances mode
        monkeypatch.setenv("AWS_LAMBDA_INITIALIZATION_TYPE", "lambda-managed-instances")
        monkeypatch.setenv("DD_COLD_START_TRACING", "true")
        cold_start._cold_start = True
        cold_start._lambda_container_initialized = False

        # Reset node stacks and wrapped loaders to get clean state
        cold_start.reset_node_stacks()
        cold_start.already_wrapped_loaders.clear()

        # Count wrapped loaders before
        wrapped_loaders_before = len(cold_start.already_wrapped_loaders)

        # Initialize cold start tracing - should skip in managed instances mode
        cold_start.initialize_cold_start_tracing()

        # Verify no loaders were wrapped
        wrapped_loaders_after = len(cold_start.already_wrapped_loaders)
        assert wrapped_loaders_before == wrapped_loaders_after

    def test_proactive_init(self):
        cold_start._cold_start = True
        cold_start._proactive_initialization = False
        cold_start._lambda_container_initialized = False
        fifteen_seconds_ago = time.time_ns() - 15_000_000_000
        cold_start.set_cold_start(fifteen_seconds_ago)
        assert cold_start.is_proactive_init()
        assert cold_start.is_new_sandbox()
        assert not cold_start.is_cold_start()
        assert cold_start.get_proactive_init_tag() == "proactive_initialization:true"
        assert cold_start.get_cold_start_tag() == "cold_start:false"

    def test_cold_start(self):
        cold_start._cold_start = True
        cold_start._proactive_initialization = False
        cold_start._lambda_container_initialized = False
        one_second_ago = time.time_ns() - 1_000_000_000
        cold_start.set_cold_start(one_second_ago)
        assert not cold_start.is_proactive_init()
        assert cold_start.is_new_sandbox()
        assert cold_start.is_cold_start()
        assert cold_start.get_proactive_init_tag() == "proactive_initialization:false"
        assert cold_start.get_cold_start_tag() == "cold_start:true"

    def test_initialize_cold_start_tracing(self):
        cold_start._cold_start = True
        cold_start.initialize_cold_start_tracing()  # testing double wrapping
        cold_start._cold_start = True
        cold_start.initialize_cold_start_tracing()
        cold_start.reset_node_stacks()
        for module_name in ["ast", "dis", "inspect"]:
            if module_name in modules:
                del modules[module_name]
        import inspect  # import some package

        assert inspect.ismodule(inspect)
        assert len(cold_start.root_nodes) == 1
        assert cold_start.root_nodes[0].module_name == "inspect"

    def test_bad_importer_find_spec_attribute_error(self):
        mock_importer = object()  # AttributeError when accessing find_spec
        meta_path.append(mock_importer)
        cold_start._cold_start = True
        cold_start.initialize_cold_start_tracing()  # safe to call
        meta_path.pop()

    def test_not_wrapping_case(self, monkeypatch):
        monkeypatch.setenv("DD_COLD_START_TRACING", "false")
        mock_importer = MagicMock()
        mock_module_spec = MagicMock()
        mock_module_spec.name = "test_name"
        mock_loader = object()
        mock_module_spec.loader = mock_loader

        def find_spec(*args, **kwargs):
            return mock_module_spec

        mock_importer.find_spec = find_spec
        meta_path.append(mock_importer)
        cold_start._cold_start = True
        cold_start.initialize_cold_start_tracing()
        assert not (mock_loader in cold_start.already_wrapped_loaders)
        meta_path.pop()

    def test_exec_module_failure_case(self):
        mock_importer = MagicMock()
        mock_module_spec = MagicMock()
        mock_module_spec.name = "test_name"
        mock_loader = MagicMock()

        def bad_exec_module(*args, **kwargs):
            raise Exception("Module failed to load")

        mock_loader.exec_module = bad_exec_module
        mock_module_spec.loader = mock_loader

        def find_spec(*args, **kwargs):
            return mock_module_spec

        mock_importer.find_spec = find_spec
        meta_path.insert(0, mock_importer)
        cold_start._cold_start = True
        cold_start.initialize_cold_start_tracing()
        cold_start.reset_node_stacks()
        try:
            import dummy_module
        except Exception as e:
            assert str(e) == "Module failed to load"
        meta_path.pop(0)  # clean up first before checking test results
        assert len(cold_start.root_nodes) == 1  # push_node should have pushed the node
        assert cold_start.root_nodes[0].module_name == mock_module_spec.name


class TestColdStartTracer:
    @pytest.fixture(autouse=True)
    def mock_tracer(self):
        mock_tracer = MagicMock()
        self.output_spans = []
        self.shared_mock_span = MagicMock()
        self.shared_mock_span.current_spans = []
        self.finish_call_count = 0

        def _finish(finish_time_s):
            module_name = self.shared_mock_span.current_spans.pop()
            self.output_spans.append(module_name)
            self.finish_call_count += 1

        self.shared_mock_span.finish = _finish

        def _trace(*args, **kwargs):
            module_name = kwargs["resource"]
            self.shared_mock_span.current_spans.append(module_name)
            return self.shared_mock_span

        mock_tracer.trace = _trace
        self.mock_activate = MagicMock()
        mock_tracer.context_provider.activate = self.mock_activate
        self.mock_trace_ctx = MagicMock()
        self.first_node_start_time_ns = 1676217209680116000
        self.cold_start_tracer = cold_start.ColdStartTracer(
            mock_tracer,
            "unittest_cold_start",
            self.first_node_start_time_ns + 2e9,
            self.mock_trace_ctx,
            3,
            ["ignored_module_a", "ignored_module_b"],
        )
        self.test_time_unit = (self.cold_start_tracer.min_duration_ms + 1) * 1e6

    def test_trace_empty_root_nodes(self):
        self.cold_start_tracer.trace([])
        assert len(self.output_spans) == 0

    def test_trace_one_root_node_no_children(self):
        node_0 = cold_start.ImportNode("node_0", None, self.first_node_start_time_ns)
        node_0.end_time_ns = self.first_node_start_time_ns + 4e6
        self.cold_start_tracer.trace([node_0])
        self.mock_activate.assert_called_once_with(self.mock_trace_ctx)
        assert self.output_spans == ["node_0", "unittest_cold_start"]

    def test_trace_one_root_node_with_children(self):
        node_0 = cold_start.ImportNode("node_0", None, self.first_node_start_time_ns)
        node_0.end_time_ns = self.first_node_start_time_ns + self.test_time_unit * 2
        node_1 = cold_start.ImportNode("node_1", None, self.first_node_start_time_ns)
        node_1.end_time_ns = self.first_node_start_time_ns + self.test_time_unit
        node_2 = cold_start.ImportNode(
            "node_2", None, self.first_node_start_time_ns + self.test_time_unit
        )
        node_2.end_time_ns = self.first_node_start_time_ns + self.test_time_unit * 2
        node_3 = cold_start.ImportNode("node_3", None, self.first_node_start_time_ns)
        node_3.end_time_ns = self.first_node_start_time_ns + self.test_time_unit
        nodes = [node_0]
        node_0.children = [node_1, node_2]
        node_1.children = [node_3]
        self.cold_start_tracer.trace(nodes)
        self.mock_activate.assert_called_with(self.mock_trace_ctx)
        assert self.finish_call_count == 5
        assert self.mock_activate.call_count == 2
        assert self.output_spans == [
            "node_3",
            "node_1",
            "node_2",
            "node_0",
            "unittest_cold_start",
        ]

    def test_trace_multiple_root_nodes(self):
        node_0 = cold_start.ImportNode("node_0", None, self.first_node_start_time_ns)
        node_0.end_time_ns = self.first_node_start_time_ns + self.test_time_unit * 2
        node_1 = cold_start.ImportNode(
            "node_1", None, self.first_node_start_time_ns + self.test_time_unit * 2
        )
        node_1.end_time_ns = self.first_node_start_time_ns + self.test_time_unit * 3
        node_2 = cold_start.ImportNode("node_2", None, self.first_node_start_time_ns)
        node_2.end_time_ns = self.first_node_start_time_ns + self.test_time_unit
        node_3 = cold_start.ImportNode(
            "node_3", None, self.first_node_start_time_ns + self.test_time_unit
        )
        node_3.end_time_ns = self.first_node_start_time_ns + self.test_time_unit * 2
        node_4 = cold_start.ImportNode(
            "node_4", None, self.first_node_start_time_ns + self.test_time_unit * 2
        )
        node_4.end_time_ns = self.first_node_start_time_ns + self.test_time_unit * 3
        nodes = [node_0, node_1]
        node_0.children = [node_2, node_3]
        node_1.children = [node_4]
        self.cold_start_tracer.trace(nodes)
        self.mock_activate.assert_called_with(self.mock_trace_ctx)
        assert self.finish_call_count == 6
        assert self.mock_activate.call_count == 3
        assert self.output_spans == [
            "node_4",
            "node_1",
            "node_2",
            "node_3",
            "node_0",
            "unittest_cold_start",
        ]

    def test_trace_min_duration(self):
        node_0 = cold_start.ImportNode("node_0", None, self.first_node_start_time_ns)
        node_0.end_time_ns = (
            self.first_node_start_time_ns
            + self.cold_start_tracer.min_duration_ms * 1e6
            - 1e5
        )
        self.cold_start_tracer.trace([node_0])
        self.mock_activate.assert_called_once_with(self.mock_trace_ctx)
        assert self.output_spans == ["unittest_cold_start"]

    def test_trace_ignore_libs(self):
        node_0 = cold_start.ImportNode("node_0", None, self.first_node_start_time_ns)
        node_0.end_time_ns = self.first_node_start_time_ns + self.test_time_unit
        node_1 = cold_start.ImportNode(
            "ignored_module_a",
            None,
            self.first_node_start_time_ns + self.test_time_unit,
        )
        node_1.end_time_ns = self.first_node_start_time_ns + self.test_time_unit * 2
        node_2 = cold_start.ImportNode(
            "ignored_module_b", None, self.first_node_start_time_ns
        )
        node_2.end_time_ns = self.first_node_start_time_ns + self.test_time_unit
        nodes = [node_0, node_1]
        node_0.children = [node_2]
        self.cold_start_tracer.trace(nodes)
        self.mock_activate.assert_called_once_with(self.mock_trace_ctx)
        assert self.output_spans == ["node_0", "unittest_cold_start"]


@pytest.mark.parametrize("lazy_import", [False, True])
def test_load_span_excludes_idle_time(monkeypatch, lazy_import):
    spans = []
    monkeypatch.setattr(wrapper.tracer, "_on_span_finish", spans.append)
    second = 1_000_000_000
    load_start = 1676217209 * second
    load_end = load_start + second
    # The sandbox stays idle for a minute before its first invocation
    function_start = load_end + 60 * second

    monkeypatch.setattr(cold_start, "_lambda_container_initialized", False)
    nodes = [cold_start.ImportNode("loaded", None, load_start, load_end)]
    if lazy_import:
        monkeypatch.setattr(cold_start, "_lambda_container_initialized", True)
        nodes.append(
            cold_start.ImportNode(
                "lazy", None, function_start + second, function_start + 2 * second
            )
        )

    function_span = wrapper.tracer.trace("aws.lambda")
    function_span.start_ns = function_start
    trace_ctx = wrapper.tracer.current_trace_context()
    function_span.finish()
    cold_start.ColdStartTracer(
        wrapper.tracer, "unittest_cold_start", function_start, trace_ctx, 3
    ).trace(nodes)

    by_resource = {span.resource: span for span in spans}
    load_span = by_resource["unittest_cold_start"]
    assert load_span.start_ns == load_start
    assert load_span.duration_ns == pytest.approx(second, abs=1000)
    assert by_resource["loaded"].parent_id == load_span.span_id
    if lazy_import:
        assert by_resource["lazy"].parent_id == function_span.span_id


def test_lazy_loaded_package_imports(monkeypatch):
    spans = []

    def finish(span):
        spans.append(span)

    monkeypatch.setattr(wrapper.tracer, "_on_span_finish", finish)
    monkeypatch.setattr(wrapper, "is_new_sandbox", lambda: True)
    monkeypatch.setattr("datadog_lambda.config.Config.trace_enabled", True)
    monkeypatch.setenv(
        "DD_COLD_START_TRACE_SKIP_LIB", "ddtrace.contrib.logging,datadog_lambda.wrapper"
    )
    monkeypatch.setenv("DD_MIN_COLD_START_DURATION", "0")

    @wrapper.datadog_lambda_wrapper
    def handler(event, context):
        import tabnanny

    lambda_context = get_mock_context()

    handler.cold_start_tracing = True
    handler({}, lambda_context)

    function_span = import_span = load_span = None
    for span in spans:
        if span.resource == "tabnanny":
            import_span = span
        elif span.name == "aws.lambda":
            function_span = span
        elif span.name == "aws.lambda.load":
            load_span = span

    assert function_span is not None
    assert import_span is not None
    assert import_span.parent_id == function_span.span_id
    assert import_span.trace_id == function_span.trace_id
    assert load_span is not None
    assert load_span.trace_id == function_span.trace_id


def test_lazy_loaded_package_imports_inside_client_span(monkeypatch):
    spans = []

    def finish(span):
        spans.append(span)

    monkeypatch.setattr(wrapper.tracer, "_on_span_finish", finish)
    monkeypatch.setattr(wrapper, "is_new_sandbox", lambda: True)
    monkeypatch.setattr("datadog_lambda.config.Config.trace_enabled", True)
    monkeypatch.setenv(
        "DD_COLD_START_TRACE_SKIP_LIB", "ddtrace.contrib.logging,datadog_lambda.wrapper"
    )
    monkeypatch.setenv("DD_MIN_COLD_START_DURATION", "0")
    # ensure the import below is not served from the module cache
    monkeypatch.delitem(modules, "colorsys", raising=False)

    @wrapper.datadog_lambda_wrapper
    def handler(event, context):
        # e.g. botocore lazily importing modules on the first DynamoDB call
        with wrapper.tracer.trace("dynamodb.command", service="aws.dynamodb") as span:
            span.set_tag("span.kind", "client")
            import colorsys  # noqa: F401

    handler({}, get_mock_context())

    function_span = client_span = import_span = None
    for span in spans:
        if span.resource == "colorsys":
            import_span = span
        elif span.name == "aws.lambda":
            function_span = span
        elif span.name == "dynamodb.command":
            client_span = span

    assert function_span is not None
    assert client_span is not None
    assert import_span is not None
    assert import_span.parent_id == function_span.span_id
    assert import_span.parent_id != client_span.span_id
    assert import_span.trace_id == function_span.trace_id
