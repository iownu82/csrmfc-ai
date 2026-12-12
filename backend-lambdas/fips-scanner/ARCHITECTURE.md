# BIS3 FIPS Compliance Scanner — Architecture

## Purpose

Continuously scan a customer's AWS GovCloud account for FIPS 140-3 compliance drift and produce POA&M-ready findings mapped to NIST SP 800-53 Rev 5 controls. Built for DIB SMBs under DFARS 252.204-7012 and CMMC L2 who require artifacts of continuous evidence that their cryptographic boundary is sound.

## Scope — v1.0 (Scanner MVP, ships end of Dec 2026)

**In scope:**
- Lambda env vars (`AWS_USE_FIPS_ENDPOINT` across all functions)
- KMS keys (customer-managed vs AWS-managed, rotation enabled)
- RDS instances (encryption at rest, SSL enforcement in transit)
- S3 buckets (default encryption, bucket-policy TLS enforcement)
- API Gateway (TLS policy TLS 1.2+ minimum, custom domain certs)
- POA&M-ready output in JSON, HTML, Markdown
- Cross-account IAM role assumption (read-only)
- Weekly scheduled scans + on-demand trigger

**Deferred to v1.1+:**
- CloudTrail SDK endpoint parsing (per-call FIPS verification)
- SNS/SQS encryption + delivery policies
- EBS volume encryption
- DynamoDB encryption + auto-scaling
- EFS encryption
- ECR image scan on push
- Multi-account scans
- API access (Pro tier)

## System architecture

```
Customer AWS Account                    BIS3 Platform (GovCloud)
+----------------------+                +----------------------------+
|                      |                |                            |
|  IAM Role            |<---sts:AssumeRole---  Scanner Lambda       |
|  FIPSScannerReadOnly |                |  (bis3-defense-fips-       |
|                      |                |   scanner, python3.12)     |
|  Attached policy:    |                |          |                 |
|   AWSLambda_         |                |          v                 |
|   ReadOnlyAccess     |                |   Scan Modules             |
|   AmazonRDSRead      |                |   - lambda_scanner         |
|   AmazonS3Read       |                |   - kms_scanner            |
|   AmazonKMSRead      |                |   - rds_scanner            |
|   APIGatewayRead     |                |   - s3_scanner             |
|                      |                |   - apigw_scanner          |
+----------------------+                |          |                 |
                                        |          v                 |
                                        |   Result aggregator        |
                                        |          |                 |
                                        |          v                 |
                                        |   Report renderers         |
                                        |   - html_renderer          |
                                        |   - markdown_renderer      |
                                        |   - poam_renderer          |
                                        |          |                 |
                                        |          v                 |
                                        |   RDS (scan history)       |
                                        |   S3 (report archive)      |
                                        |                            |
                                        +----------------------------+
```

## IAM model — cross-account trust

Customer creates IAM role `BIS3FIPSScannerReadOnly` with:

**Trust policy** (grants BIS3 scanner Lambda role permission to assume):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {
      "AWS": "arn:aws-us-gov:iam::615978631048:role/bis3-defense-fips-scanner-role"
    },
    "Action": "sts:AssumeRole",
    "Condition": {
      "StringEquals": {
        "sts:ExternalId": "<per-customer-unique-uuid>"
      }
    }
  }]
}
```

**Permissions policy** (read-only, minimal — principle of least privilege):

- `lambda:ListFunctions`, `lambda:GetFunctionConfiguration`
- `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus`, `kms:GetKeyPolicy`
- `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `rds:DescribeDBParameters`
- `s3:ListAllMyBuckets`, `s3:GetBucketEncryption`, `s3:GetBucketPolicy`, `s3:GetBucketPolicyStatus`
- `apigateway:GET` (for domain names, stages, methods)
- `sts:GetCallerIdentity` (for scan context metadata)

External ID is per-customer UUID generated at onboarding — prevents confused-deputy attacks (an attacker who knows the BIS3 role ARN still cannot assume the customer role without the external ID).

## Scan result schema (pydantic v2)

Every scanner module produces a list of `Finding` objects:

```python
from datetime import date, datetime
from decimal import Decimal
from typing import List, Literal, Optional
from uuid import UUID

from pydantic import BaseModel


class PoamDraft(BaseModel):
    """POA&M-ready draft entry, populated only for FAIL findings."""
    weakness_id: str                      # auto-generated, e.g. BIS3-SC13-001
    weakness_name: str
    weakness_description: str
    source_identifier: str                # "BIS3-FIPS-Scanner-v1.0"
    control: str                          # NIST 800-53, e.g. "SC-13"
    scheduled_completion_date: date       # 30/60/90 days based on severity
    estimated_cost: Optional[Decimal] = None
    recommended_actions: List[str]


class Finding(BaseModel):
    scan_id: UUID
    scan_timestamp: datetime
    customer_account_id: str
    region: str
    resource_type: str                    # "lambda", "kms", "rds", "s3", "apigw"
    resource_id: str                      # ARN
    resource_name: str                    # human-readable
    control_id: str                       # NIST 800-53 Rev 5, e.g. "SC-13"
    check_name: str                       # e.g. "fips_endpoint_env_var"
    status: Literal["PASS", "FAIL", "WARN", "NOT_APPLICABLE"]
    severity: Literal["HIGH", "MEDIUM", "LOW", "INFO"]
    actual_value: Optional[str] = None
    expected_value: Optional[str] = None
    remediation: str                      # how to fix
    poam_draft: Optional[PoamDraft] = None
```

## Output formats

| Format | Purpose | Consumer |
|---|---|---|
| **JSON** | Machine-readable, API consumption, archived to S3 | API clients, BIS3 platform ingest |
| **HTML** | Human review, email-friendly, embedded CSS, no external deps | Customer CISO/compliance lead |
| **Markdown** | Paste into tickets, change management, email | Customer eng team |
| **POA&M CSV** | Row per FAIL, columns match eMASS POA&M template | Customer compliance officer / auditor |

## Data flow

1. **Trigger** — EventBridge cron (weekly default) OR API call OR manual UI trigger
2. **AssumeRole** — scanner Lambda calls STS AssumeRole into customer account using external ID
3. **Parallel scan** — all 5 scanner modules run concurrently via `ThreadPoolExecutor`
4. **Aggregate** — results combined, deduplicated, sorted by severity
5. **Persist** — raw results to RDS (tenant_id-scoped), report artifacts to S3
6. **Render** — report renderers produce HTML/MD/CSV from the result set
7. **Notify** — SES email to customer with report link (new findings only after first scan)
8. **Expose** — React UI shows scan history, latest report, trend charts

## Deployment model

- **Scanner Lambda**: `bis3-defense-fips-scanner`, python3.12, 1024 MB memory, 5 min timeout
- **Scheduler**: EventBridge rule, weekly at 02:00 UTC per customer (jittered by customer UUID so not all customer scans fire at the same minute)
- **State**: RDS tables `scan_history` + `findings`, partitioned by tenant_id
- **Artifacts**: S3 bucket `bis3-defense-scan-reports`, prefix `<tenant_id>/<scan_id>/`, lifecycle to Glacier at 90 days, delete at 7 years (DFARS retention)
- **IAM**: Scanner Lambda role has `sts:AssumeRole` on customer trust policies via trusted principal pattern

## Testing strategy

- **Unit tests** (`tests/unit/`) — mock all boto3 calls with `moto`; each scanner module independently testable
- **Integration tests** (`tests/integration/`) — real AWS calls against a dedicated test GovCloud account; tagged `@pytest.mark.integration`, skipped by default in CI
- **Fixture data** (`tests/fixtures/`) — sanitized boto3 response samples for mocking

## Non-goals (explicitly)

- **Not active defense** — this is an attestation tool, not an EDR
- **Not a vulnerability scanner** — complements AWS Inspector, not replaces
- **Not cross-cloud** — AWS GovCloud only in v1.0; Azure Government in v2+
- **Not a CSPM** — narrower scope than Wiz/Prisma; FIPS-focused
- **Not a compliance platform** — findings feed INTO CSRMFC AI platform SSP/POA&M in v2

## v1.1 roadmap (post-ship, Q2 2027)

- Multi-account support (customer org with 5+ accounts)
- Daily scan option (Pro tier)
- API access (`GET /api/v1/scans`, `POST /api/v1/scans/trigger`)
- Historical trend charts
- Finding suppression workflow (customer marks false positives)
- Custom severity thresholds per customer

## v2.0 — fold into CSRMFC AI platform

- Findings become native evidence sources in Platform SSP workflows
- Auto-populated POA&M entries into customer's platform POA&M lifecycle
- Mapped across NIST 800-53 Rev 5, 800-171 Rev 2, CMMC L2
- Scanner tier becomes "Platform basic" — upgrade path to full platform

## Open design questions (resolve during build)

1. Should scheduled scans be customer-controlled (they set the cron) or BIS3-controlled (we jitter by UUID)? — **leaning BIS3-controlled for simplicity**
2. Should the IAM trust policy require MFA? — **no for v1.0, scanner is cross-account service-to-service**
3. Should reports be delivered via email attachment or download link? — **download link only; attachments break DKIM for some customer mail servers**
4. How long before a failed finding auto-closes if remediated? — **re-scan confirms remediation; 2 consecutive PASS scans auto-closes the POA&M draft**
