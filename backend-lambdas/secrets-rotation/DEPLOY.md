# secrets-rotation: Deploy Guide

Single-user rotation for `bis3-defense/<env>/rds/{audit_app,poam_app,sprs_app}`.
Function `bis3-defense-db-secret-rotation`, stack `csrmfc-secrets-rotation-<env>`.

## Ownership: this is OUR code, not AWS-maintained

This replaces the AWS Serverless Application Repository app
`SecretsManagerRDSPostgreSQLRotationSingleUser` (superseded PR #23). The SAR
version cannot (a) send a SCRAM verifier instead of the plaintext password
(our pgaudit `log=all` / `log_statement=ddl` would write the plaintext to
CloudWatch) or (b) skip rotation for roles that are not provisioned yet.

**We accept the maintenance burden:**
- psycopg pin updates
- Lambda runtime deprecations
- Secrets Manager rotation-contract changes
- security review

An **annual review** is tracked in `docs/operations/runbook.md`.

## Standing rule

A rotation schedule **must not be enabled** on a secret until that secret carries
`DbRoleProvisioned=true` (set by the migration Lambda together with
`DbRoleProvisionedAt` and `DbRoleName`). The schedules are therefore gated
behind `EnableRotationSchedules` (default `false`). The handler also checks
the tags at every step. If they are missing or wrong, it logs
`ROTATION_GUARD_SKIPPED_MISSING_TAG` and exits 0.

## Prerequisites

1. Each secret's JSON has `engine/host/port/dbname/username/password`. To add
   them, run `scripts/deploy/02-create-secrets.sh --add-rotation-fields`.
2. The migration Lambda has created the three roles, and each secret is tagged
   `DbRoleProvisioned=true`:
   `aws secretsmanager describe-secret --secret-id <name> --query Tags`
3. The audit-logs, poam and sprs Lambdas are redeployed with the `_shared/db.py`
   single-retry fix, so warm containers survive a rotation.

## Build and deploy (owner runs; GovCloud writes are manual)

psycopg's binary wheel for arm64 is `manylinux_2_28_aarch64`, which needs
glibc 2.28. The python3.12 runtime is AL2023 (glibc 2.34), so the wheel is
compatible.

```bash
cd backend-lambdas/secrets-rotation
sam build --use-container          # or: pip install -r requirements.txt -t .aws-sam/... \
                                   #   --platform manylinux_2_28_aarch64 --only-binary=:all:
# First deploy with schedules OFF:
sam deploy --stack-name csrmfc-secrets-rotation-dev --region us-gov-west-1 \
  --capabilities CAPABILITY_NAMED_IAM --resolve-s3 \
  --parameter-overrides Environment=dev VpcSubnetIds=<3 private subnets> \
    VpcSecurityGroupIds=<lambda sg> PlatformKmsKeyArn=<platform cmk arn> \
    AuditSecretArn=<arn> PoamSecretArn=<arn> SprsSecretArn=<arn> \
    EnableRotationSchedules=false
# After all three secrets show DbRoleProvisioned=true, redeploy with:
#   EnableRotationSchedules=true
```

## Verify

- Run `describe-secret` on each secret. Expect `RotationEnabled: true`,
  `RotationRules.AutomaticallyAfterDays: 30`, and a `NextRotationDate` about 30
  days out. Nothing rotates immediately (`RotateImmediatelyOnUpdate: false`).
- On the first rotation, the Lambda logs should show `ROTATION_GUARD_PASSED`,
  `DB_PASSWORD_SET … method=scram-sha-256`, `testSecret: … verified`, and
  `ROTATION_COMPLETE`.
- The postgres log group should contain `SCRAM-SHA-256$` in the `ALTER ROLE`
  statement and never a plaintext password.
- The data Lambdas should show either no `DB_AUTH_RETRY*` lines, or
  `DB_AUTH_RETRY_RECOVERED` only.

## Rollback

- Redeploy with `EnableRotationSchedules=false`. This removes the schedules;
  the secrets keep their current values.
- If a rotation fails mid-way, AWSCURRENT is unchanged. Before the next
  attempt, check the logs and clear `AWSPENDING` if needed.
