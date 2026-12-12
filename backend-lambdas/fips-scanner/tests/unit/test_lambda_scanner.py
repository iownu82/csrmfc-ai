"""
Unit tests for src.scanners.lambda_scanner

Uses unittest.mock to stub boto3 Lambda client calls directly. No moto, no
live AWS. This is the proper unit-test pattern: we test our code's logic
in isolation, not AWS SDK behavior.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from src.scanners.lambda_scanner import scan_lambda_fips_endpoints


MOCK_ACCOUNT_ID = "123456789012"
MOCK_REGION = "us-east-1"


def _make_mock_client(functions, configs, error_on_configs=None):
    client = MagicMock()
    error_on_configs = error_on_configs or {}

    paginator = MagicMock()
    paginator.paginate.return_value = iter([{"Functions": functions}])
    client.get_paginator.return_value = paginator

    def get_config(**kwargs):
        name = kwargs["FunctionName"]
        if name in error_on_configs:
            raise error_on_configs[name]
        return configs[name]

    client.get_function_configuration.side_effect = get_config
    return client


def _arn(name):
    return f"arn:aws:lambda:{MOCK_REGION}:{MOCK_ACCOUNT_ID}:function:{name}"


def test_single_lambda_pass():
    functions = [{"FunctionName": "good-function", "FunctionArn": _arn("good-function")}]
    configs = {"good-function": {"Environment": {"Variables": {"AWS_USE_FIPS_ENDPOINT": "true"}}}}
    client = _make_mock_client(functions, configs)

    findings = scan_lambda_fips_endpoints(
        lambda_client=client,
        scan_id=uuid4(),
        scan_timestamp=datetime.now(timezone.utc),
        customer_account_id=MOCK_ACCOUNT_ID,
        region=MOCK_REGION,
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.status == "PASS"
    assert f.severity == "INFO"
    assert f.resource_name == "good-function"
    assert f.control_id == "SC-13"
    assert f.actual_value == "true"
    assert f.poam_draft is None


def test_single_lambda_fail_missing_env_var():
    functions = [{"FunctionName": "bad-function", "FunctionArn": _arn("bad-function")}]
    configs = {"bad-function": {}}
    client = _make_mock_client(functions, configs)

    findings = scan_lambda_fips_endpoints(
        lambda_client=client,
        scan_id=uuid4(),
        scan_timestamp=datetime.now(timezone.utc),
        customer_account_id=MOCK_ACCOUNT_ID,
        region=MOCK_REGION,
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.status == "FAIL"
    assert f.severity == "HIGH"
    assert f.actual_value == "(unset)"
    assert f.poam_draft is not None
    assert f.poam_draft.control == "SC-13"


def test_single_lambda_fail_wrong_value():
    functions = [{"FunctionName": "wrong-value", "FunctionArn": _arn("wrong-value")}]
    configs = {"wrong-value": {"Environment": {"Variables": {"AWS_USE_FIPS_ENDPOINT": "false"}}}}
    client = _make_mock_client(functions, configs)

    findings = scan_lambda_fips_endpoints(
        lambda_client=client,
        scan_id=uuid4(),
        scan_timestamp=datetime.now(timezone.utc),
        customer_account_id=MOCK_ACCOUNT_ID,
        region=MOCK_REGION,
    )

    assert len(findings) == 1
    assert findings[0].status == "FAIL"
    assert findings[0].actual_value == "false"


def test_mixed_lambdas_pass_and_fail():
    functions = [
        {"FunctionName": "pass-1", "FunctionArn": _arn("pass-1")},
        {"FunctionName": "pass-2", "FunctionArn": _arn("pass-2")},
        {"FunctionName": "fail-1", "FunctionArn": _arn("fail-1")},
        {"FunctionName": "fail-2", "FunctionArn": _arn("fail-2")},
    ]
    configs = {
        "pass-1": {"Environment": {"Variables": {"AWS_USE_FIPS_ENDPOINT": "true"}}},
        "pass-2": {"Environment": {"Variables": {"AWS_USE_FIPS_ENDPOINT": "true", "FOO": "bar"}}},
        "fail-1": {},
        "fail-2": {"Environment": {"Variables": {"OTHER_VAR": "x"}}},
    }
    client = _make_mock_client(functions, configs)

    findings = scan_lambda_fips_endpoints(
        lambda_client=client,
        scan_id=uuid4(),
        scan_timestamp=datetime.now(timezone.utc),
        customer_account_id=MOCK_ACCOUNT_ID,
        region=MOCK_REGION,
    )

    assert len(findings) == 4
    passes = [f for f in findings if f.status == "PASS"]
    fails = [f for f in findings if f.status == "FAIL"]
    assert len(passes) == 2
    assert len(fails) == 2


def test_empty_account_returns_no_findings():
    client = _make_mock_client(functions=[], configs={})
    findings = scan_lambda_fips_endpoints(
        lambda_client=client,
        scan_id=uuid4(),
        scan_timestamp=datetime.now(timezone.utc),
        customer_account_id=MOCK_ACCOUNT_ID,
        region=MOCK_REGION,
    )
    assert findings == []


def test_scan_context_populated_on_findings():
    functions = [{"FunctionName": "any-func", "FunctionArn": _arn("any-func")}]
    configs = {"any-func": {"Environment": {"Variables": {"AWS_USE_FIPS_ENDPOINT": "true"}}}}
    client = _make_mock_client(functions, configs)

    scan_id = uuid4()
    scan_ts = datetime.now(timezone.utc)

    findings = scan_lambda_fips_endpoints(
        lambda_client=client,
        scan_id=scan_id,
        scan_timestamp=scan_ts,
        customer_account_id=MOCK_ACCOUNT_ID,
        region=MOCK_REGION,
    )

    assert findings[0].scan_id == scan_id
    assert findings[0].scan_timestamp == scan_ts
    assert findings[0].customer_account_id == MOCK_ACCOUNT_ID
    assert findings[0].region == MOCK_REGION


def test_poam_draft_has_30_day_target_for_high_severity():
    functions = [{"FunctionName": "fail-me", "FunctionArn": _arn("fail-me")}]
    configs = {"fail-me": {}}
    client = _make_mock_client(functions, configs)

    scan_ts = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
    findings = scan_lambda_fips_endpoints(
        lambda_client=client,
        scan_id=uuid4(),
        scan_timestamp=scan_ts,
        customer_account_id=MOCK_ACCOUNT_ID,
        region=MOCK_REGION,
    )

    assert findings[0].poam_draft is not None
    delta_days = (findings[0].poam_draft.scheduled_completion_date - scan_ts.date()).days
    assert delta_days == 30


def test_api_error_on_single_function_does_not_block_scan():
    functions = [
        {"FunctionName": "healthy", "FunctionArn": _arn("healthy")},
        {"FunctionName": "broken", "FunctionArn": _arn("broken")},
    ]
    configs = {"healthy": {"Environment": {"Variables": {"AWS_USE_FIPS_ENDPOINT": "true"}}}}
    errors = {"broken": RuntimeError("access denied")}
    client = _make_mock_client(functions, configs, error_on_configs=errors)

    findings = scan_lambda_fips_endpoints(
        lambda_client=client,
        scan_id=uuid4(),
        scan_timestamp=datetime.now(timezone.utc),
        customer_account_id=MOCK_ACCOUNT_ID,
        region=MOCK_REGION,
    )

    assert len(findings) == 2
    by_name = {f.resource_name: f for f in findings}
    assert by_name["healthy"].status == "PASS"
    assert by_name["broken"].status == "WARN"
