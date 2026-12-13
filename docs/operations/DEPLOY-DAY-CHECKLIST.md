# CSRMFC AI — Deploy-Day Checklist

**Owner:** Fredrick Ballard (CyberSME, BIS3 LLC CTO)
**Last updated:** 2026-12-13, tag `v2.3.0-audit-remediation-complete`
**Purpose:** One sheet of glass for standing up a CSRMFC AI environment
(dev / staging / prod) with all 2026-12 audit remediations in effect.

## How to use this document

Each PHASE below is **order-dependent on the ones above it** — do not skip
forward. Inside a phase the tasks are serial too unless flagged `[parallel-ok]`.

Each task has:

- **Preconditions** — what must be true before starting
- **Command / action** — what to run or do, verbatim
- **Verification** — how you know it worked
- **Rollback** — how to back out
- **Audit-finding reference** — which finding this closes

If a task's verification fails, **STOP** and resolve before proceeding.
Downstream tasks assume the upstream state is correct.

---

## PHASE 0 — Preconditions (before touching AWS)

### 0.1 Confirm local repo state matches origin

```bash
cd ~/Documents/csrmfc-ai
git fetch --all --tags
git status                # Should show "working tree clean"
git describe --tags       # Should include v2.3.0-audit-remediation-complete
```

**Verification:** `git status` clean. HEAD >= `v2.3.0-audit-remediation-complete`.
**Rollback:** `git reset --hard v2.3.0-audit-remediation-complete`

### 0.2 Confirm GovCloud AWS CLI profile is authenticated

```bash
aws sts get-caller-identity --profile govcloud --region us-gov-west-1
```

**Verification:** Returns `arn:aws-us-gov:iam::615978631048:user/<your-user>`.
**Rollback:** `aws configure --profile govcloud`.

### 0.3 Confirm you can see the critical Terraform modules

```bash
ls -la infra/cicd/ infra/foundation/ infra/backend/ infra/frontend/ | head
ls -la backend-lambdas/_shared/migrations/
```

**Verification:** All directories present. Migration files 001 through 005.sql all exist.

### 0.4 Rebuild the shared Lambda layer BEFORE any apply (N-M-1)

```bash
cd ~/Documents/csrmfc-ai/lambda-layers/shared
./build.sh
```

**Verification:** `ls python/` shows `authlib/` but **does NOT** show `jose/` or `python_jose-*.dist-info/`. If `jose/` is present, H-2 is at risk — stop and investigate.
**Rollback:** N/A (the python/ dir is gitignored; re-run `./build.sh`).
**Closes:** N-M-1.

---

## PHASE 1 — CI/CD IAM reconcile (unblocks GitHub Actions)

Current state: `github-actions-backend-deploy` and
`github-actions-frontend-deploy` roles exist on live GovCloud but are
missing policies the current TF declares. This is why the past
7 months of deploys have been 403-ing.

### 1.1 Review the diff `infra/cicd/` will apply

```bash
cd ~/Documents/csrmfc-ai/infra/cicd
terraform init                     # if not already initialized
terraform workspace select dev      # or staging / prod
terraform plan -out=cicd.tfplan
```

**Verification:** Plan should show:
- `aws_iam_role_policy.frontend_deploy` modified → adds `kms:GenerateDataKey + Encrypt + Decrypt + ReEncrypt* + DescribeKey` scoped to the platform CMK (N-H-4 gap fix we shipped).
- `aws_iam_role_policy.backend_deploy` modified → `lambda:UpdateFunctionCode + PublishVersion + UpdateAlias + GetFunction + GetAlias` present.
- `data "aws_kms_alias" "platform"` added.
- **Zero destroy actions** on any existing role.

Read every line. If anything proposes destruction of a resource you want
to keep, STOP.

### 1.2 Apply

```bash
terraform apply cicd.tfplan
```

**Verification:**
```bash
aws iam get-role-policy \
    --role-name github-actions-frontend-deploy \
    --policy-name frontend-deploy-policy \
    --profile govcloud --region us-gov-west-1 | grep -A5 "AllowKmsForFrontendBucketUploads"
```
Should return the KMS statement block.

**Rollback:**
```bash
terraform state rm aws_iam_role_policy.frontend_deploy   # if things go wrong
# Then re-attach the prior policy manually from AWS Console history
```

### 1.3 Add GitHub Actions secrets (deploy-frontend.yml needs them)

Go to `github.com/iownu82/csrmfc-ai/settings/secrets/actions` and add:

| Name | Value |
|---|---|
| `VITE_COGNITO_POOL_ID` | `us-gov-west-1_0VaQnbcFH` (current dev — swap per env) |
| `VITE_COGNITO_CLIENT_ID` | `anrf7jlfgfevp7c6esu705p7k` (current dev — swap per env) |
| `VITE_API_URL` | `https://api.staging.csrmfc.com` (per env) |

**Verification:** `github.com/iownu82/csrmfc-ai/settings/secrets/actions`
shows three secrets listed (values are redacted after save).

**Rollback:** Delete the secrets in the same UI. The workflow will fail
at build-time with a clear "secret undefined" message.

**Closes:** operational deploy enablement (not an audit finding per se,
but blocks every subsequent phase that triggers CI).

### 1.4 Test the CI roles by pushing a no-op to main

```bash
git commit --allow-empty -m "test: verify deploy-backend + deploy-frontend workflows (post-N-H-4)"
git push
```

Watch `github.com/iownu82/csrmfc-ai/actions`. Both workflows should run
and pass. If frontend fails on `kms:GenerateDataKey`, Phase 1.2 didn't
take — repeat it.

---

## PHASE 2 — Secrets Manager setup (per-role DB creds for C-3)

C-3 established EXPECTED_DB_ROLE allowlist, requiring each Lambda to
connect as a per-role Postgres user (`audit_app`, `poam_app`, `sprs_app`)
rather than a shared superuser. Per-role creds live in Secrets Manager.

The full procedure is `backend-lambdas/_shared/secrets-setup.md`
(6 steps). High-level summary:

### 2.1 Create three secrets

```bash
for role in audit_app poam_app sprs_app; do
    PASS=$(openssl rand -base64 32 | tr -d /=+ | head -c 32)
    aws secretsmanager create-secret \
        --name "bis3-defense/dev/rds/${role}" \
        --description "RDS per-role creds (${role})" \
        --secret-string "{\"username\":\"${role}\",\"password\":\"${PASS}\"}" \
        --kms-key-id alias/bis3-defense-platform \
        --profile govcloud --region us-gov-west-1
    echo "Created bis3-defense/dev/rds/${role}"
done
```

Capture the three secret ARNs returned.

### 2.2 Grant each Lambda its OWN secret ARN (least privilege)

Edit each Lambda SAM template to pass its secret ARN as `DbSecretArn`:

```yaml
# backend-lambdas/audit-logs/template.yaml
  AuditLogsFunction:
    Properties:
      Environment:
        Variables:
          DB_SECRET_ARN: !Ref DbSecretArn         # already present
          EXPECTED_DB_ROLE: audit_app              # already present
```

At `sam deploy`:
```bash
sam deploy \
    --parameter-overrides DbSecretArn=arn:aws-us-gov:secretsmanager:us-gov-west-1:615978631048:secret:bis3-defense/dev/rds/audit_app-XXXXX \
    ...
```

**Verification:**
```bash
aws lambda invoke --function-name bis3-defense-audit-logs \
    --payload '{"httpMethod":"OPTIONS","path":"/audit"}' /tmp/resp.json \
    --profile govcloud --region us-gov-west-1
cat /tmp/resp.json
```
Should return a 204 without the AU-9 role-allowlist refusal.

**Closes:** C-3.

---

## PHASE 3 — RDS Terraform baseline import (H-4)

Full runbook: `infra/backend/RDS-IMPORT.md` (8 steps, with per-step
`aws cli` commands).

### 3.1 Take a pre-import snapshot

```bash
aws rds create-db-snapshot \
    --db-instance-identifier csrmfc-dev \
    --db-snapshot-identifier csrmfc-dev-pre-h4-import-$(date +%Y%m%d) \
    --profile govcloud --region us-gov-west-1
```

Wait for status `available`.

### 3.2 Enable pgaudit + attach the TF parameter group

See RDS-IMPORT.md §3 Option A. One modify-db-instance + one reboot.

### 3.3 Convert master creds to AWS-managed

```bash
aws rds modify-db-instance \
    --db-instance-identifier csrmfc-dev \
    --manage-master-user-password \
    --master-user-secret-kms-key-id alias/bis3-defense-platform \
    --apply-immediately \
    --profile govcloud --region us-gov-west-1
```

### 3.4 Terraform import (10 resources — see RDS-IMPORT.md §4)

### 3.5 Plan + verify zero destroys on existing resources

```bash
cd infra/backend
terraform plan -out=rds-baseline.tfplan
```

**The plan MUST show:** 0 destroys for `aws_db_instance.main`,
`aws_db_subnet_group.main`, `aws_db_parameter_group.main`,
`aws_security_group.rds`. If any of these show destroy,
STOP — RDS-IMPORT.md §5 covers the recovery.

### 3.6 Apply

```bash
terraform apply rds-baseline.tfplan
```

New resources created: S3 audit_archive bucket, Firehose streams for
RDS + VPC Flow Logs (N-H-4), subscription filters.

### 3.7 Verify the audit pipeline

Within ~5 minutes, an object should land in
`s3://bis3-defense-audit-archive-dev-615978631048/rds-postgresql/year=*`.

**Closes:** H-4, N-H-4.

---

## PHASE 4 — Database migrations 001 through 005

```bash
cd ~/Documents/csrmfc-ai/backend-lambdas/_shared/migrations

# Connect via psql using the master secret
SECRET=$(aws rds describe-db-instances \
    --db-instance-identifier csrmfc-dev \
    --query 'DBInstances[0].MasterUserSecret.SecretArn' \
    --output text --profile govcloud --region us-gov-west-1)
CREDS=$(aws secretsmanager get-secret-value --secret-id "$SECRET" \
    --query SecretString --output text --profile govcloud --region us-gov-west-1)
export PGPASSWORD=$(echo "$CREDS" | jq -r .password)
PGUSER=$(echo "$CREDS" | jq -r .username)
PGHOST=$(aws rds describe-db-instances \
    --db-instance-identifier csrmfc-dev \
    --query 'DBInstances[0].Endpoint.Address' \
    --output text --profile govcloud --region us-gov-west-1)

# Apply in order
for m in 001_audit_logs.sql 002_poam.sql 003_sprs.sql \
         004_audit_log_hash_chain.sql 005_poam_sequence_defender.sql; do
    echo "Applying $m ..."
    psql "host=$PGHOST port=5432 user=$PGUSER dbname=csrmfc sslmode=require" < "$m"
done
```

### 4.1 Verify post-apply state

```sql
-- C-3: three roles exist
SELECT rolname FROM pg_roles WHERE rolname IN ('audit_app', 'poam_app', 'sprs_app');
-- M-2: next_poam_number is SECURITY DEFINER with pinned search_path
SELECT prosecdef, proconfig FROM pg_proc WHERE proname = 'next_poam_number';
-- C-4: audit_log hash chain columns
SELECT column_name FROM information_schema.columns
WHERE table_name = 'audit_log' AND column_name IN ('previous_hash', 'entry_hash');
-- M-2: poam_app has SELECT only on poam_sequence (not INSERT/UPDATE)
SELECT privilege_type FROM information_schema.role_table_grants
WHERE grantee = 'poam_app' AND table_name = 'poam_sequence';
```

**Closes:** C-3, C-4, M-2.

---

## PHASE 5 — Data Lambda redeploy with per-role secrets

Now that RDS is TF-managed and secrets exist, redeploy audit-logs / poam /
sprs with the correct `DbSecretArn` param. Each Lambda template already
declares the parameter (from C-3 work); you just pass it at deploy.

```bash
cd ~/Documents/csrmfc-ai/backend-lambdas/audit-logs
sam build
sam deploy --parameter-overrides \
    DbSecretArn=arn:aws-us-gov:secretsmanager:us-gov-west-1:615978631048:secret:bis3-defense/dev/rds/audit_app-XXXXX \
    DbHost=<rds-endpoint> \
    CognitoUserPoolId=<POOL_ID> \
    CognitoClientId=<CLIENT_ID> \
    CognitoAuthorizerId=<AUTHORIZER_ID> \
    AllowedOrigins="https://app.csrmfc.com" \
    ApiId=<SHARED_API_ID> \
    ApiRootResourceId=<ROOT_ID>

# Repeat for poam/ and sprs/ with their own secret ARNs
```

### 5.1 Smoke test each endpoint returns 401 (correct — no token sent)

```bash
curl -i https://api.staging.csrmfc.com/audit
curl -i https://api.staging.csrmfc.com/poam
curl -i https://api.staging.csrmfc.com/sprs/some-system-id
```

All three should return `401 Unauthorized`. `500` = something wrong at
Lambda cold-start (env var missing, DB connection failure, or you hit
the NC-1 regression — but N-C-1 was fixed in `1b6650b`, so if you
trigger it, something upstream changed).

---

## PHASE 6 — Frontend deploy

```bash
# Just push to main — deploy-frontend.yml now runs cleanly
git commit --allow-empty -m "deploy: prod SPA"
git push
```

Verify the bundle's CSP + no demo credentials (CI does this automatically
per the build guards we added in ce76d2d):

```bash
aws s3 cp s3://bis3-defense-app-staging/index.html /tmp/index.html \
    --profile govcloud --region us-gov-west-1
grep "Content-Security-Policy" /tmp/index.html    # Should show prod-strict CSP
```

---

## PHASE 7 — Domain migration (bis3ai.com → csrmfc.com)

**Full runbook:** `docs/operations/domain-migration-plan.md` (8 steps).

Summary of order:
1. Register / verify csrmfc.com DNS zone
2. Request new ACM certs IN ADDITION to current ones
3. Add DNS validation records in csrmfc.com zone
4. TF-ify domain_name attributes via variable
5. Flip CNAMEs at Cloudflare
6. Smoke-test new domain
7. Decommission old domain
8. Repeat for prod

Do NOT execute this in-line with the others — it needs a dedicated
maintenance window + rollback via Cloudflare CNAME re-flip.

---

## PHASE 8 — Final verification

### 8.1 Pytest in CI

```bash
cd ~/Documents/csrmfc-ai/backend-lambdas
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-test.txt
pytest -v
```

Expected: **83 passed in <1s** (foundation suite from L-4).

### 8.2 CloudWatch logs — confirm audit events flow

Trigger a login + a POST /audit from the frontend, then:

```bash
aws logs filter-log-events \
    --log-group-name /aws/lambda/bis3-defense-audit-logs \
    --filter-pattern '{ $.audit_event = * }' \
    --profile govcloud --region us-gov-west-1 \
    --start-time $(date -u -d '5 minutes ago' +%s000)
```

Should return structured JSON log events.

### 8.3 S3 audit archive bucket — confirm Firehose delivery

```bash
aws s3 ls s3://bis3-defense-audit-archive-dev-615978631048/rds-postgresql/ \
    --recursive --profile govcloud --region us-gov-west-1 | head
aws s3 ls s3://bis3-defense-audit-archive-dev-615978631048/vpc-flow-logs/ \
    --recursive --profile govcloud --region us-gov-west-1 | head
```

Both prefixes should have objects within 15 minutes of traffic.

### 8.4 Object Lock on the audit bucket — confirm it's COMPLIANCE mode

```bash
aws s3api get-object-lock-configuration \
    --bucket bis3-defense-audit-archive-dev-615978631048 \
    --profile govcloud --region us-gov-west-1
```

Should show `Mode: COMPLIANCE`, `Days: 1826` (5 years).

---

## Rollback matrix

| Phase | Rollback trigger | Rollback step | Blast radius |
|---|---|---|---|
| 0 | repo state wrong | `git reset --hard v2.3.0-audit-remediation-complete` | local only |
| 1 | IAM apply breaks something | `terraform state rm aws_iam_role_policy.*`, restore previous policy | CI deploys only |
| 2 | Secret creation fails | `aws secretsmanager delete-secret --force-delete-without-recovery` | no prod impact (nothing deployed yet) |
| 3 | RDS TF import diverges | Restore from Phase 3.1 snapshot via `restore-db-instance-from-db-snapshot` | **full RDS outage until restore completes** (~15 min) |
| 4 | Migration fails | Roll back the specific migration (none implemented yet; use `psql` manually) | DB schema divergence |
| 5 | Lambda deploy fails | `sam deploy` the previous version from the Lambda `live` alias | per-endpoint outage |
| 6 | Frontend deploy fails | `aws s3 sync` the previous `dist/` from an earlier GitHub Actions artifact | SPA 404s |
| 7 | Domain cutover fails | Flip Cloudflare CNAME back to old target (seconds) | TLS handshake failure during the cutover minute |

---

## What this checklist closes

Closes the operational gap between "all audit findings fixed in code"
(tag `v2.3.0-audit-remediation-complete`) and "deployed GovCloud
environment running with all remediations in effect."

Every task above corresponds to a runbook already in the repo:
- `infra/backend/RDS-IMPORT.md` — Phase 3
- `backend-lambdas/_shared/secrets-setup.md` — Phase 2
- `docs/operations/domain-migration-plan.md` — Phase 7
- `docs/architecture/httpOnly-cookies-migration.md` — follow-up after Phase 6 (optional)

This checklist is the index.
