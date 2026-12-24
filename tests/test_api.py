import logging
import os
from unittest.mock import MagicMock, patch

import pytest

import datadog_lambda.api as api


class TestDatadogLambdaAPI:
    @pytest.fixture(autouse=True)
    def empty_environ(self, monkeypatch):
        # Start each test from an empty environment.
        for name in list(os.environ):
            monkeypatch.delenv(name)
        for name in (
            "DD_API_KEY_SECRET_ARN",
            "DD_API_KEY_SSM_NAME",
            "DD_KMS_API_KEY",
            "DD_API_KEY",
            "DATADOG_API_KEY",
            "AWS_REGION",
        ):
            monkeypatch.setenv(name, "")

    @pytest.fixture(autouse=True)
    def reset_api_key(self):
        api.api_key = None

    @patch("datadog_lambda.config.Config.fips_mode_enabled", True)
    @patch("botocore.session.Session.create_client")
    def test_secrets_manager_fips_endpoint(self, mock_boto3_client, monkeypatch):
        mock_client = MagicMock()
        mock_client.get_secret_value.return_value = {"SecretString": "test-api-key"}
        mock_boto3_client.return_value = mock_client

        monkeypatch.setenv("AWS_REGION", "us-gov-east-1")
        monkeypatch.setenv(
            "DD_API_KEY_SECRET_ARN",
            "arn:aws:secretsmanager:us-gov-east-1:1234567890:secret:key-name-123ABC",
        )

        api_key = api.get_api_key()

        mock_boto3_client.assert_called_with(
            "secretsmanager",
            endpoint_url="https://secretsmanager-fips.us-gov-east-1.amazonaws.com",
            region_name="us-gov-east-1",
        )
        assert api_key == "test-api-key"

    @patch("botocore.session.Session.create_client")
    def test_secrets_manager_different_region(self, mock_boto3_client, monkeypatch):
        mock_client = MagicMock()
        mock_client.get_secret_value.return_value = {"SecretString": "test-api-key"}
        mock_boto3_client.return_value = mock_client

        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv(
            "DD_API_KEY_SECRET_ARN",
            "arn:aws:secretsmanager:us-west-1:1234567890:secret:key-name-123ABC",
        )

        api_key = api.get_api_key()

        mock_boto3_client.assert_called_with(
            "secretsmanager",
            endpoint_url=None,
            region_name="us-west-1",
        )
        assert api_key == "test-api-key"

    @patch("datadog_lambda.config.Config.fips_mode_enabled", True)
    @patch("botocore.session.Session.create_client")
    def test_secrets_manager_different_region_but_still_fips(
        self, mock_boto3_client, monkeypatch
    ):
        mock_client = MagicMock()
        mock_client.get_secret_value.return_value = {"SecretString": "test-api-key"}
        mock_boto3_client.return_value = mock_client

        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv(
            "DD_API_KEY_SECRET_ARN",
            "arn:aws:secretsmanager:us-west-1:1234567890:secret:key-name-123ABC",
        )

        api_key = api.get_api_key()

        mock_boto3_client.assert_called_with(
            "secretsmanager",
            endpoint_url="https://secretsmanager-fips.us-west-1.amazonaws.com",
            region_name="us-west-1",
        )
        assert api_key == "test-api-key"

    @patch("datadog_lambda.config.Config.fips_mode_enabled", True)
    @patch("botocore.session.Session.create_client")
    def test_ssm_fips_endpoint_supported_region(self, mock_boto3_client, monkeypatch):
        mock_client = MagicMock()
        mock_client.get_parameter.return_value = {
            "Parameter": {"Value": "test-api-key"}
        }
        mock_boto3_client.return_value = mock_client

        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("DD_API_KEY_SSM_NAME", "test-ssm-param")

        api_key = api.get_api_key()

        mock_boto3_client.assert_called_with(
            "ssm", endpoint_url="https://ssm-fips.us-east-1.amazonaws.com"
        )
        assert api_key == "test-api-key"

    @patch("datadog_lambda.config.Config.fips_mode_enabled", True)
    @patch("datadog_lambda.config.Config.is_gov_region", True)
    @patch("botocore.session.Session.create_client")
    def test_ssm_gov_endpoint(self, mock_boto3_client, monkeypatch):
        mock_client = MagicMock()
        mock_client.get_parameter.return_value = {
            "Parameter": {"Value": "test-api-key"}
        }
        mock_boto3_client.return_value = mock_client

        monkeypatch.setenv("AWS_REGION", "us-gov-west-1")
        monkeypatch.setenv("DD_API_KEY_SSM_NAME", "test-ssm-param")

        api_key = api.get_api_key()

        mock_boto3_client.assert_called_with("ssm", endpoint_url=None)
        assert api_key == "test-api-key"

    @patch("datadog_lambda.config.Config.fips_mode_enabled", True)
    @patch("botocore.session.Session.create_client")
    def test_ssm_fips_endpoint_unsupported_region(
        self, mock_boto3_client, monkeypatch, caplog
    ):
        mock_client = MagicMock()
        mock_client.get_parameter.return_value = {
            "Parameter": {"Value": "test-api-key"}
        }
        mock_boto3_client.return_value = mock_client

        monkeypatch.setenv("AWS_REGION", "eu-west-1")
        monkeypatch.setenv("DD_API_KEY_SSM_NAME", "test-ssm-param")

        with caplog.at_level(logging.WARNING, logger="datadog_lambda.api"):
            api_key = api.get_api_key()

        mock_boto3_client.assert_called_with("ssm", endpoint_url=None)
        assert api_key == "test-api-key"
        assert any(
            "does not support SSM FIPS endpoints" in record.getMessage()
            for record in caplog.records
            if record.name == "datadog_lambda.api" and record.levelno >= logging.WARNING
        )

    @patch("datadog_lambda.config.Config.fips_mode_enabled", True)
    @patch("botocore.session.Session.create_client")
    @patch("datadog_lambda.api.decrypt_kms_api_key")
    def test_kms_fips_endpoint(self, mock_decrypt_kms, mock_boto3_client, monkeypatch):
        mock_client = MagicMock()
        mock_boto3_client.return_value = mock_client
        mock_decrypt_kms.return_value = "test-api-key"

        monkeypatch.setenv("AWS_REGION", "us-gov-west-1")
        monkeypatch.setenv("DD_KMS_API_KEY", "encrypted-api-key")

        api_key = api.get_api_key()

        mock_boto3_client.assert_called_with(
            "kms", endpoint_url="https://kms-fips.us-gov-west-1.amazonaws.com"
        )
        assert api_key == "test-api-key"

    @patch("botocore.session.Session.create_client")
    def test_no_fips_for_standard_regions(self, mock_boto3_client, monkeypatch):
        mock_client = MagicMock()
        mock_client.get_secret_value.return_value = {"SecretString": "test-api-key"}
        mock_boto3_client.return_value = mock_client

        monkeypatch.setenv("AWS_REGION", "us-west-2")
        monkeypatch.setenv(
            "DD_API_KEY_SECRET_ARN",
            "arn:aws:secretsmanager:us-west-2:1234567890:secret:key-name-123ABC",
        )

        api.get_api_key()

        mock_boto3_client.assert_called_with(
            "secretsmanager", endpoint_url=None, region_name="us-west-2"
        )
