import unittest

from datadog_lambda.module_name import modify_module_name


class TestModifyModuleName(unittest.TestCase):
    def test_modify_module_name(self):
        assert (
            modify_module_name("lambda/handler/name.bar") == "lambda.handler.name.bar"
        )
        assert (
            modify_module_name("lambda.handler/name.biz") == "lambda.handler.name.biz"
        )
        assert modify_module_name("foo.handler") == "foo.handler"
