# BIS3 FIPS Compliance Scanner

**Continuous FIPS 140-3 compliance evidence for AWS GovCloud.**
Built for DIB SMBs pursuing CMMC Level 2 under DFARS 252.204-7012.

---

## What it does

Scans your AWS GovCloud account and produces POA&M-ready findings showing which resources are **compliant** vs **non-compliant** with FIPS 140-3 cryptographic requirements. Each finding is mapped to the applicable NIST SP 800-53 Rev 5 control (SC-8, SC-13, SC-28) and includes recommended remediation steps.

**What gets checked (v1.0):**
- Lambda functions: `AWS_USE_FIPS_ENDPOINT` env var present and `true`
- KMS keys: customer-managed vs AWS-managed, rotation enabled
- RDS instances: encryption at rest enforced, SSL in transit enforced
- S3 buckets: default encryption configured, bucket policy enforces TLS
- API Gateway: TLS policy at TLS 1.2+ minimum, custom domain certificate present

**What you get:**
- Weekly scan report delivered to your inbox (HTML + download links)
- Findings as JSON, HTML, Markdown
- POA&M-ready draft entries (CSV, matches eMASS format)
- Historical trend data (drift over time)
- Dashboard access at `scanner.csrmfc.com`

---

## Why it exists

Your CMMC L2 assessor will ask: "Can you prove you enforce FIPS 140-3 cryptography across your entire GovCloud environment, continuously, with evidence?"

Most DIB SMBs cannot. They set FIPS endpoints once, drift happens silently, and the evidence surfaces as a POA&M finding during assessment — weeks or months after the drift started.

The Scanner catches drift the week it happens, produces assessor-ready evidence, and gives your compliance team a trending view of posture — not a quarterly scramble.

---

## Pricing

| Tier | Price | Includes |
|---|---|---|
| **Starter** | $500/month | 1 AWS account, weekly scans, all 5 resource types, HTML + Markdown + CSV reports |
| **Pro** | $1,000/month | Up to 5 AWS accounts, daily scans, API access, custom severity thresholds, JSON export, trend charts |

Annual pricing: 2 months free (pay 10 months for 12).

---

## Customer onboarding — 15 minutes

### Step 1 — Create the IAM role (5 min)

In your AWS GovCloud console, create an IAM role named `BIS3FIPSScannerReadOnly` with:

**Trust policy** — copy from your BIS3 dashboard after account creation (includes your unique External ID):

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
        "sts:ExternalId": "<your-unique-external-id>"
      }
    }
  }]
}
```

**Permissions policy** — paste this inline policy (minimal read-only scope):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "lambda:ListFunctions",
      "lambda:GetFunctionConfiguration",
      "kms:ListKeys",
      "kms:DescribeKey",
      "kms:GetKeyRotationStatus",
      "kms:GetKeyPolicy",
      "rds:DescribeDBInstances",
      "rds:DescribeDBClusters",
      "rds:DescribeDBParameters",
      "s3:ListAllMyBuckets",
      "s3:GetBucketEncryption",
      "s3:GetBucketPolicy",
      "s3:GetBucketPolicyStatus",
      "apigateway:GET",
      "sts:GetCallerIdentity"
    ],
    "Resource": "*"
  }]
}
```

### Step 2 — Enter credentials in BIS3 dashboard (5 min)

At `scanner.csrmfc.com`:

1. Account ID: your GovCloud account number
2. Region: `us-gov-west-1` or `us-gov-east-1`
3. Role ARN: `arn:aws-us-gov:iam::<your-account>:role/BIS3FIPSScannerReadOnly`
4. External ID: (pre-filled, generated per customer)

Click **Test Connection**. If the role trust is correct, you'll see `Connected ✓`.

### Step 3 — Run first scan (5 min)

Click **Scan Now**. First scan takes 60-120 seconds depending on resource count. Results appear in the dashboard.

Weekly scheduled scans begin immediately — same day of week, same hour, every week.

---

## Example report snippet

```
BIS3 FIPS Compliance Scanner Report
Scan ID:        bis3-scan-2026-12-15T02:00:00Z-a4f2
Customer:       Example Defense Industries LLC
Account:        123456789012
Region:         us-gov-west-1
Resources:      47 scanned (18 Lambda, 3 KMS, 2 RDS, 19 S3, 5 API GW)

Summary
-------
PASS:  41 (87%)
FAIL:   5 (11%)  [SC-13: 3, SC-28: 1, SC-8: 1]
WARN:   1  (2%)

Top findings (sorted by severity)
---------------------------------
[HIGH] Lambda bis3-ingest-lambda missing AWS_USE_FIPS_ENDPOINT
  Control: SC-13 (Cryptographic Protection)
  Current: (unset)
  Expected: "true"
  Remediation: Add environment variable AWS_USE_FIPS_ENDPOINT=true
               via Terraform in modules/lambda/main.tf or via
               aws lambda update-function-configuration CLI.
  POA&M draft: BIS3-SC13-001 — 30-day remediation target

[HIGH] S3 bucket customer-uploads missing default encryption
  Control: SC-28 (Protection of Information at Rest)
  Current: none
  Expected: AES256 or aws:kms
  Remediation: aws s3api put-bucket-encryption --bucket customer-uploads
               --server-side-encryption-configuration file://encrypt.json
  POA&M draft: BIS3-SC28-001 — 30-day remediation target

... (3 more findings)
```

---

## Security

- **Read-only access** — the IAM policy above lists every API call the Scanner makes. No `*:Create`, `*:Update`, `*:Delete`, `*:Put*` ever appear.
- **External ID required** — attacker who knows the BIS3 role ARN still cannot assume your role without your unique External ID.
- **Audit trail** — every scan logs `sts:AssumeRole` + API calls in your CloudTrail. You can see exactly what the Scanner did and when.
- **FIPS endpoints enforced** — the Scanner itself uses `AWS_USE_FIPS_ENDPOINT=true`. We meet the standard we check.
- **Data residency** — scan results and reports stored in AWS GovCloud us-gov-west-1. No commercial AWS. No cross-region replication outside GovCloud.
- **Encryption** — scan results encrypted at rest with customer-managed KMS, in transit via TLS 1.2+ enforced.
- **Deletion** — findings purge 7 years after scan date (DFARS retention), POA&M drafts purge 30 days after status = Closed.

---

## About BIS3 Defense

BIS3 Defense is a SDVOSB + VOSB + WOSB cybersecurity firm based in Plano, TX. The Scanner is built by a 20-year DoD cybersecurity engineer (Fredrick Ballard, F-35 JPO, Raytheon AOC tech lead, Army DCO) and run alongside the broader CSRMFC AI compliance platform.

- **UEI:** ZJ4MRJGQD9Q5
- **CAGE:** 9HSD3
- **Web:** scanner.csrmfc.com · bis3defense.com
- **Contact:** fredrick@bis3defense.com

---

## License

Proprietary. © 2026 BIS3 LLC dba BIS3 Defense.
