# CSRMFC AI: Operations Runbook

Recurring operational duties and standing rules. Procedures for specific
deploys live in `scripts/deploy/README.md`,
`docs/operations/DEPLOY-DAY-CHECKLIST.md` and each Lambda's `DEPLOY.md`.

## Standing rules

| Rule | Why | Enforced by |
|---|---|---|
| A Secrets Manager rotation schedule may only be enabled on an app DB secret that carries `DbRoleProvisioned=true` (plus `DbRoleProvisionedAt`, `DbRoleName`). | Postgres can't tell a single-user rotator "role missing" apart from "wrong password". Rotating before the role exists would fail or diverge. | The migration Lambda (`backend-lambdas/db-migrate`) sets the tags. The rotation Lambda checks them; it ships separately. |
| No plaintext password in any `ALTER ROLE` / `CREATE ROLE`. Send client-computed SCRAM-SHA-256 verifiers only. | pgaudit `log=all` and `log_statement=ddl` write statement text to CloudWatch (IA-5, AU-9). | The migration Lambda, covered by an integration test that checks the server log. |
| Terraform 1.7+ `removed {}` blocks don't parse in tfsec. Use direct resource deletion plus `terraform state rm` instead. Example: PR #30. | tfsec 1.28.x (pinned in `security.yml`) fails with "Unsupported block type". The SARIF stays empty, so the required security gate fails. | The tfsec job in `security.yml`. |

## Schema migrations

- Use `bis3-defense-db-migrate` (`backend-lambdas/db-migrate/DEPLOY.md`) to deploy it, run it, and **tear it down** afterwards. It holds read access to the RDS master secret.
- Never edit a migration file after it has been applied. Add a new `NNN_*.sql` instead; the runner refuses sha256 drift.

## Deploy-day smoke tests (`SMOKE_JWT`)

The deploy-day orchestrator (`scripts/deploy/12-dec20-maintenance.sh`, Groups G and J) and future deploy days check authenticated API routes with a real user token. The Cognito pool enforces MFA, so a script can't log in by itself.

1. Log in to the app with MFA, using a dedicated smoke-test user where possible.
2. Copy the **ID token** from the session. It's valid for about 1 hour.
3. Paste it when the script prompts `SMOKE_JWT:`. Input is hidden.

Rules:
- The token lives only in the script's memory for that run. It is never logged, written to disk, put in `config.env`, or exported.
- The data-API calls go to the `feoc1mj5m2` execute-api `/dev` URL. `api.staging.csrmfc.com` serves the auth API, not the data routes.
- The unauthenticated login check (`--smoke-login`) sends SRP step 1 only: an email plus a random `srpA`, and no password. It expects `200` plus `ChallengeName=PASSWORD_VERIFIER`. The email is prompted for and never logged.
- The audit write check POSTs `/audit` with `action=deploy_day.smoke` and reads the row back with `GET /audit`. There is no bastion, so this replaces psql.

## Backlog

| Item | When | Notes |
|---|---|---|
| KMS alias `alias/alias/csrmfc-cloudtrail-key` has a doubled `alias/` prefix | After Dec 20 | Branch `fix(infra)/cloudtrail-alias-doubled-prefix`. First check whether CloudTrail or anything else references it. If something does: create a correctly named alias, update the references, then delete the old alias. If nothing does: delete it. Delete only the alias, never the key. |
| Orphan secret `bis3-defense/staging/rds/master` (placeholder for the deleted `csrmfc-db-prod`) | **Dec 20, manual** | Code side: PR #30 removes the resources from Terraform. **Don't** do a full `infra/foundation` apply, because it would also push a provider no-op diff to the Cognito user pool (`UpdateUserPool`). Instead: (1) `terraform -chdir=infra/foundation state rm aws_secretsmanager_secret_version.rds_master_placeholder aws_secretsmanager_secret.rds_master` (state only); (2) `aws secretsmanager delete-secret --secret-id bis3-defense/staging/rds/master --recovery-window-in-days 30`; (3) `terraform -chdir=infra/foundation plan` should show only the Cognito no-op. CloudTrail 2026-12-10 to 17 showed no Lambda or service reads. |
| Foundation plan shows `aws_cognito_user_pool.main` in-place: `+ user_attribute_update_settings {}` | **After Dec 20, own investigation PR** | An AWS provider diff on the **production** auth pool. Applying it calls `UpdateUserPool` on the live pool. Investigate: check `UpdateUserPool` semantics for this setting, then either pin the block in code so the plan comes out clean, or apply it in a controlled window. Until then, **never run a full `infra/foundation` apply**; use targeted operations only. |
| ~~`infra/polish` plan fails because `data.aws_kms_alias.aws_backup_east` (`alias/aws/backup`) is empty in us-gov-east-1~~ | **Resolved 2026-12-17 (PR #27)** | Option (c): the lookup is removed, and the DR-only east vault uses the AWS-managed default KMS key. The rationale is in `infra/polish/backup-plan.tf`. The polish plan now gives 11 to add and no errors. |
