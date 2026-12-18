# CSRMFC AI — Per-Role RDS Secrets Setup

> **Superseded (2026-12-17).** This describes the old manual psql flow against `csrmfc-db-prod` (since deleted), using `bis3-defense/staging/rds/master`, which is no longer managed and is scheduled for deletion. The current flow uses the `bis3-defense/<env>/rds/{audit_app,poam_app,sprs_app}` secrets (`scripts/deploy/02-create-secrets.sh`), and the in-VPC migration Lambda (`backend-lambdas/db-migrate/DEPLOY.md`) sets the role passwords as SCRAM verifiers. Kept for history only.

This document is the one-time setup to enable **AU-9** (append-only audit log),
**AC-6** (least privilege), and **SC-3** (security function isolation)
controls at the database layer, not just at the Lambda layer.

Audit finding **C-3** from 2026-12-12 identified that the Lambdas were
connecting as the RDS master user, bypassing every `REVOKE DELETE, TRUNCATE`
in the migrations. This recipe fixes that by:

1. Creating one Secrets Manager secret per app role (`audit_app`, `poam_app`, `sprs_app`)
2. Setting each Postgres role's password to match
3. Pointing each Lambda's `DB_SECRET_ARN` at its own role's secret
4. Letting `_shared/db.py`'s defense-in-depth `EXPECTED_DB_ROLE` check
   enforce the correct role at cold-start

## Prerequisites

- AWS CLI configured for GovCloud (`aws sts get-caller-identity` returns
  account `615978631048`)
- `psql` client with network reach to `csrmfc-db-prod.***.us-gov-west-1.rds.amazonaws.com`
  via bastion, SSM port-forward, or VPN
- You have the current master password in Secrets Manager
  (`bis3-defense/staging/rds/master`)

## Step 1 — Generate strong passwords and create the three secrets

Do these in AWS CloudShell (session-scoped credentials — no keys on disk):

```bash
REGION=us-gov-west-1
ACCOUNT=615978631048

for role in audit_app poam_app sprs_app; do
  # Generate a 32-char random password, URL-safe alphabet
  PASS=$(openssl rand -base64 48 | tr -d '/+=' | head -c 32)

  # Store in Secrets Manager under a clean name
  SECRET_NAME="bis3-defense/staging/rds/${role}"

  aws secretsmanager create-secret \
    --name "$SECRET_NAME" \
    --description "DB credentials for ${role} — least-privilege role for CSRMFC AI Lambda" \
    --secret-string "{\"username\":\"${role}\",\"password\":\"${PASS}\"}" \
    --region $REGION

  # Capture the ARN for later
  ARN=$(aws secretsmanager describe-secret --secret-id "$SECRET_NAME" --region $REGION --query ARN --output text)
  echo "${role}_ARN=${ARN}"
done
```

Record the three ARNs that print — they're your inputs for the Lambda redeploy.

## Step 2 — Set each Postgres role's password to match the secret

Connect to RDS as the master user (bastion / SSM / VPN — whatever path you have),
then for each role:

```sql
-- Read the password from the secret (don't paste it inline in psql history).
-- One safe pattern: pass it in via psql's -v and a shell heredoc from a file
-- descriptor that never touches disk:

\set audit_pass `aws secretsmanager get-secret-value --secret-id bis3-defense/staging/rds/audit_app --region us-gov-west-1 --query SecretString --output text | jq -r .password`
ALTER ROLE audit_app WITH PASSWORD :'audit_pass';

\set poam_pass `aws secretsmanager get-secret-value --secret-id bis3-defense/staging/rds/poam_app --region us-gov-west-1 --query SecretString --output text | jq -r .password`
ALTER ROLE poam_app WITH PASSWORD :'poam_pass';

\set sprs_pass `aws secretsmanager get-secret-value --secret-id bis3-defense/staging/rds/sprs_app --region us-gov-west-1 --query SecretString --output text | jq -r .password`
ALTER ROLE sprs_app WITH PASSWORD :'sprs_pass';
```

## Step 3 — Prove each role actually login works

Still from the same bastion / SSM shell:

```bash
for role in audit_app poam_app sprs_app; do
  PASS=$(aws secretsmanager get-secret-value \
    --secret-id "bis3-defense/staging/rds/${role}" \
    --region us-gov-west-1 \
    --query SecretString --output text | jq -r .password)

  PGPASSWORD="$PASS" psql \
    -h csrmfc-db-prod.***.us-gov-west-1.rds.amazonaws.com \
    -U "$role" -d csrmfc \
    -c "SELECT current_user, session_user;" \
    && echo "  ✓ ${role} login works"
done
```

## Step 4 — Prove the REVOKE is actually in effect

This is the smoke test the audit asked for. As the audit_app user:

```bash
PGPASSWORD="$AUDIT_APP_PASS" psql -h $DB_HOST -U audit_app -d csrmfc <<'SQL'
-- Should succeed (INSERT + SELECT are granted)
INSERT INTO audit_log (action, actor_id) VALUES ('setup.smoke_test', '00000000-0000-0000-0000-000000000000');
SELECT count(*) FROM audit_log WHERE action='setup.smoke_test';

-- Should FAIL with "permission denied for table audit_log"
DELETE FROM audit_log WHERE action='setup.smoke_test';

-- Should FAIL
TRUNCATE audit_log;

-- Should FAIL
UPDATE audit_log SET action='x' WHERE action='setup.smoke_test';
SQL
```

Expected output: the INSERT and SELECT succeed, the DELETE/TRUNCATE/UPDATE
each return `ERROR: permission denied for table audit_log`.

If DELETE or TRUNCATE succeeds, STOP. The REVOKE in `001_audit_logs.sql`
isn't in effect for this role. Re-apply the migration.

Repeat for `poam_app` on `poam` (DELETE/TRUNCATE must fail; UPDATE should
succeed — POAM rows are editable), and `sprs_app` on `sprs_assessment`
(DELETE/TRUNCATE must fail; UPDATE should succeed).

## Step 5 — Re-deploy each Lambda with its own secret ARN

Each `sam deploy` from the CloudShell path used tonight, replacing
`DbSecretArn` with the matching per-role ARN captured in Step 1:

```bash
# Example for audit-logs
sam deploy \
  --stack-name csrmfc-audit-logs-dev \
  --region us-gov-west-1 \
  --capabilities CAPABILITY_IAM \
  --no-confirm-changeset \
  --resolve-s3 \
  --parameter-overrides \
    Environment=dev \
    ApiId=feoc1mj5m2 \
    ApiRootResourceId=9bsxlbpjk7 \
    CognitoAuthorizerId=60kl0x \
    DbHost=<REAL RDS ENDPOINT> \
    DbSecretArn=<AUDIT_APP ARN FROM STEP 1> \
    VpcSubnetIds=subnet-0480721475d9dd1fe,subnet-0d92bbeac8b7bdef8,subnet-02b4bbf1e6fb2d9ee \
    VpcSecurityGroupIds=sg-0e22ba034fd802805
```

Repeat for `csrmfc-poam-dev` (poam_app ARN) and `csrmfc-sprs-dev` (sprs_app ARN).

Re-deploy the API stage after each:

```bash
aws apigateway create-deployment --rest-api-id feoc1mj5m2 --stage-name dev --region us-gov-west-1
```

## Step 6 — Verify the defense-in-depth check actually fires

Deliberately misconfigure one Lambda with the master secret ARN and watch
it fail at cold-start:

```bash
# Temporarily point audit-logs at the master secret
sam deploy ... DbSecretArn=<MASTER_SECRET_ARN> ...

# Hit the /audit endpoint and watch CloudWatch Logs
aws logs tail /aws/lambda/bis3-defense-audit-logs --region us-gov-west-1 --follow
```

Expected CloudWatch log:
```
ERROR  DB role forbidden: connected as 'master'; allowed roles are
       ['audit_app', 'poam_app', 'sprs_app']. Refusing to serve.
```

Then re-deploy with the correct secret ARN. If the check didn't fire,
the env var `EXPECTED_DB_ROLE` wasn't set — check the SAM template.

## Rotation

Secrets Manager supports automatic rotation via a Lambda. For now, rotate
manually every 90 days by:

1. Generate a new password.
2. `aws secretsmanager put-secret-value --secret-id <arn> --secret-string ...`
3. In psql: `ALTER ROLE <role> WITH PASSWORD '<new_pass>';`
4. The Lambda picks up the new password on its next cold-start (Secrets
   Manager fetch is cached per-execution-env, so wait up to ~15 min, or
   force a cold-start by changing any env var).

Log the rotation date in `docs/audits/` or wherever your SSP control
evidence lives.

## Files that changed to support this

- `backend-lambdas/_shared/db.py` — role allowlist + EXPECTED_DB_ROLE check
- `backend-lambdas/audit-logs/template.yaml` — EXPECTED_DB_ROLE=audit_app
- `backend-lambdas/poam/template.yaml` — EXPECTED_DB_ROLE=poam_app
- `backend-lambdas/sprs/template.yaml` — EXPECTED_DB_ROLE=sprs_app
- `backend-lambdas/_shared/migrations/001_audit_logs.sql` — audit_app REVOKEs (pre-existing)
- `backend-lambdas/_shared/migrations/002_poam.sql` — poam_app REVOKEs (pre-existing)
- `backend-lambdas/_shared/migrations/003_sprs.sql` — sprs_app REVOKEs (pre-existing)
