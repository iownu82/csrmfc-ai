"""
Lambda FIPS Compliance Scanner

Iterates all Lambda functions in the customer account and checks for the
AWS_USE_FIPS_ENDPOINT=true environment variable. Missing or incorrect value
produces a FAIL finding mapped to NIST SP 800-53 Rev 5 SC-13 (Cryptographic
Protection).

Design notes:
    - Reads via boto3 lambda.list_functions + get_function_configuration
    - Pagination handled automatically via boto3 paginator
    - Returns List[Finding] - never raises for individual function errors
      (logs and continues so partial results still land in the report)
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, List
from uuid import UUID

if TYPE_CHECKING:
    from mypy_boto3_lambda import LambdaClient

from src.schemas import Finding, PoamDraft

logger = logging.getLogger(__name__)

# Control reference
CONTROL_ID_SC13 = "SC-13"
CHECK_NAME = "fips_endpoint_env_var"
FIPS_ENV_VAR = "AWS_USE_FIPS_ENDPOINT"
EXPECTED_VALUE = "true"


def scan_lambda_fips_endpoints(
    lambda_client: "LambdaClient",
    scan_id: UUID,
    scan_timestamp: datetime,
    customer_account_id: str,
    region: str,
) -> List[Finding]:
    """
    Scan all Lambda functions in the account for AWS_USE_FIPS_ENDPOINT compliance.

    Args:
        lambda_client: boto3 lambda client, pre-configured for customer account
                       via STS AssumeRole credentials.
        scan_id: UUID of this scan run.
        scan_timestamp: When the scan started (UTC).
        customer_account_id: 12-digit AWS account ID.
        region: AWS region (e.g. "us-gov-west-1").

    Returns:
        List of Finding objects, one per Lambda function scanned.
        FAIL findings include populated poam_draft.
    """
    findings: List[Finding] = []
    paginator = lambda_client.get_paginator("list_functions")

    for page in paginator.paginate():
        for function_summary in page.get("Functions", []):
            function_name = function_summary["FunctionName"]
            function_arn = function_summary["FunctionArn"]

            try:
                finding = _check_function(
                    lambda_client=lambda_client,
                    function_name=function_name,
                    function_arn=function_arn,
                    scan_id=scan_id,
                    scan_timestamp=scan_timestamp,
                    customer_account_id=customer_account_id,
                    region=region,
                )
                findings.append(finding)
            except Exception as exc:
                # Log and continue so one bad function doesn't block the scan
                logger.warning(
                    "Failed to check function %s: %s", function_name, exc
                )
                findings.append(
                    _build_error_finding(
                        function_name=function_name,
                        function_arn=function_arn,
                        error_message=str(exc),
                        scan_id=scan_id,
                        scan_timestamp=scan_timestamp,
                        customer_account_id=customer_account_id,
                        region=region,
                    )
                )

    logger.info(
        "Lambda scan complete: %d functions scanned, %d FAIL, %d PASS",
        len(findings),
        sum(1 for f in findings if f.status == "FAIL"),
        sum(1 for f in findings if f.status == "PASS"),
    )
    return findings


def _check_function(
    lambda_client: "LambdaClient",
    function_name: str,
    function_arn: str,
    scan_id: UUID,
    scan_timestamp: datetime,
    customer_account_id: str,
    region: str,
) -> Finding:
    """Check a single function's FIPS env var. Returns one Finding."""
    config = lambda_client.get_function_configuration(FunctionName=function_name)
    env_vars = config.get("Environment", {}).get("Variables", {})
    actual_value = env_vars.get(FIPS_ENV_VAR)

    if actual_value == EXPECTED_VALUE:
        return Finding(
            scan_id=scan_id,
            scan_timestamp=scan_timestamp,
            customer_account_id=customer_account_id,
            region=region,
            resource_type="lambda",
            resource_id=function_arn,
            resource_name=function_name,
            control_id=CONTROL_ID_SC13,
            check_name=CHECK_NAME,
            status="PASS",
            severity="INFO",
            actual_value=actual_value,
            expected_value=EXPECTED_VALUE,
            remediation="No action required.",
        )

    # FAIL path
    actual_display = actual_value if actual_value is not None else "(unset)"
    return Finding(
        scan_id=scan_id,
        scan_timestamp=scan_timestamp,
        customer_account_id=customer_account_id,
        region=region,
        resource_type="lambda",
        resource_id=function_arn,
        resource_name=function_name,
        control_id=CONTROL_ID_SC13,
        check_name=CHECK_NAME,
        status="FAIL",
        severity="HIGH",
        actual_value=actual_display,
        expected_value=EXPECTED_VALUE,
        remediation=(
            f"Set environment variable {FIPS_ENV_VAR}=true on Lambda "
            f"function {function_name}. Update via Terraform in your "
            f"Lambda module, or as a stopgap: "
            f"`aws lambda update-function-configuration "
            f"--function-name {function_name} "
            f"--environment \"Variables={{{FIPS_ENV_VAR}=true}}\"`"
        ),
        poam_draft=PoamDraft(
            weakness_id=f"BIS3-SC13-LAMBDA-{function_name[:40]}",
            weakness_name=(
                f"Lambda function {function_name} does not enforce "
                "FIPS 140-3 endpoints"
            ),
            weakness_description=(
                f"Lambda function {function_name} is missing the "
                f"AWS_USE_FIPS_ENDPOINT=true environment variable. "
                "boto3 calls from this function may route through non-FIPS "
                "AWS service endpoints, violating NIST SP 800-53 Rev 5 "
                "SC-13 (Cryptographic Protection) and DFARS 252.204-7012 "
                "cryptographic controls."
            ),
            source_identifier="BIS3-FIPS-Scanner-v1.0",
            control=CONTROL_ID_SC13,
            scheduled_completion_date=(
                (scan_timestamp + timedelta(days=30)).date()
            ),
            recommended_actions=[
                f"Add AWS_USE_FIPS_ENDPOINT=true to the Lambda's environment "
                "variables, preferably via Terraform (locals.env.aws_use_fips_endpoint pattern).",
                "Redeploy the function and verify via "
                "aws lambda get-function-configuration.",
                "Check CloudTrail for SDK UserAgent to confirm FIPS "
                "endpoint is now in use.",
            ],
        ),
    )


def _build_error_finding(
    function_name: str,
    function_arn: str,
    error_message: str,
    scan_id: UUID,
    scan_timestamp: datetime,
    customer_account_id: str,
    region: str,
) -> Finding:
    """Produce a WARN finding when we couldn't check a specific function."""
    return Finding(
        scan_id=scan_id,
        scan_timestamp=scan_timestamp,
        customer_account_id=customer_account_id,
        region=region,
        resource_type="lambda",
        resource_id=function_arn,
        resource_name=function_name,
        control_id=CONTROL_ID_SC13,
        check_name=CHECK_NAME,
        status="WARN",
        severity="MEDIUM",
        actual_value=None,
        expected_value=EXPECTED_VALUE,
        remediation=(
            f"Scanner could not read configuration for {function_name}: "
            f"{error_message}. Verify the BIS3FIPSScannerReadOnly IAM role "
            "has lambda:GetFunctionConfiguration permission on this function."
        ),
    )
