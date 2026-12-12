"""
Pydantic v2 schemas for BIS3 FIPS Compliance Scanner.

Every scanner module produces List[Finding] objects. FAIL findings
include populated PoamDraft objects used by the POA&M renderer to
emit eMASS-compatible CSV rows.
"""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal
from typing import List, Literal, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


FindingStatus = Literal["PASS", "FAIL", "WARN", "NOT_APPLICABLE"]
FindingSeverity = Literal["HIGH", "MEDIUM", "LOW", "INFO"]
ResourceType = Literal["lambda", "kms", "rds", "s3", "apigw"]


class PoamDraft(BaseModel):
    """
    POA&M-ready draft entry for a FAIL finding. Matches eMASS POA&M
    template columns where practical. Populated only when a Finding
    has status=FAIL.
    """

    model_config = ConfigDict(frozen=True)

    weakness_id: str = Field(
        description="Auto-generated unique ID, e.g. BIS3-SC13-LAMBDA-foo"
    )
    weakness_name: str = Field(max_length=200)
    weakness_description: str
    source_identifier: str = Field(
        default="BIS3-FIPS-Scanner-v1.0",
        description="Tool identifier for audit trail",
    )
    control: str = Field(
        description="NIST SP 800-53 Rev 5 control ID, e.g. 'SC-13'"
    )
    scheduled_completion_date: date = Field(
        description=(
            "Target remediation date; default 30 days for HIGH, 60 for MEDIUM, "
            "90 for LOW relative to scan_timestamp."
        )
    )
    estimated_cost: Optional[Decimal] = Field(
        default=None,
        description="Estimated remediation cost in USD; optional",
    )
    recommended_actions: List[str] = Field(
        description="Ordered list of concrete remediation steps"
    )


class Finding(BaseModel):
    """
    One scanner check against one resource. Multiple Findings per scan.
    """

    model_config = ConfigDict(frozen=True)

    # Scan context
    scan_id: UUID = Field(default_factory=uuid4)
    scan_timestamp: datetime
    customer_account_id: str = Field(
        pattern=r"^\d{12}$",
        description="12-digit AWS account ID",
    )
    region: str = Field(description="AWS region, e.g. 'us-gov-west-1'")

    # Resource context
    resource_type: ResourceType
    resource_id: str = Field(description="Resource ARN")
    resource_name: str = Field(description="Human-readable resource name")

    # Check context
    control_id: str = Field(
        description="NIST 800-53 Rev 5 control, e.g. 'SC-13'"
    )
    check_name: str = Field(
        description="Internal check identifier, e.g. 'fips_endpoint_env_var'"
    )

    # Result
    status: FindingStatus
    severity: FindingSeverity
    actual_value: Optional[str] = Field(
        default=None, description="What the scanner found"
    )
    expected_value: Optional[str] = Field(
        default=None, description="What should be present"
    )
    remediation: str = Field(description="How to fix")

    # POA&M (populated only for FAIL)
    poam_draft: Optional[PoamDraft] = None


class ScanResult(BaseModel):
    """Top-level scan output. One instance per scan run."""

    model_config = ConfigDict(frozen=True)

    scan_id: UUID
    scan_timestamp: datetime
    customer_account_id: str
    region: str
    tenant_id: str = Field(description="BIS3 internal tenant identifier")

    findings: List[Finding]

    @property
    def summary(self) -> dict:
        """Count findings by status for the report headline."""
        return {
            "total": len(self.findings),
            "pass": sum(1 for f in self.findings if f.status == "PASS"),
            "fail": sum(1 for f in self.findings if f.status == "FAIL"),
            "warn": sum(1 for f in self.findings if f.status == "WARN"),
            "not_applicable": sum(
                1 for f in self.findings if f.status == "NOT_APPLICABLE"
            ),
        }

    @property
    def high_severity_fails(self) -> List[Finding]:
        """FAILs with HIGH severity — the auditor's first concern."""
        return [
            f
            for f in self.findings
            if f.status == "FAIL" and f.severity == "HIGH"
        ]
