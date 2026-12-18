# db-migrate: Deploy, Run, Teardown

Phase A of `docs/operations/end-to-end-wiring-plan-2026-12-17.md`. Function
`bis3-defense-db-migrate` is Terraform-managed (`infra/backend/migration-lambda.tf`).
It is **invoked manually only**.

## What a run does (idempotent)

1. Takes `pg_advisory_lock`, so runs can't overlap. `reserved_concurrent_executions = 1` also enforces this.
2. Applies `_shared/migrations/NNN_*.sql` in order.
   - Each file runs in one transaction together with its `schema_migrations(version, sha256)` row.
   - Applied versions are skipped.
   - An edited, already-applied file fails the run (`MIGRATION_DRIFT`).
3. For each of `audit_app`, `poam_app`, `sprs_app`:
   - Checks that the role exists.
   - Tries to log in with the secret's password. If that works, the password is left unchanged. Otherwise it sets the password as a **SCRAM-SHA-256 verifier computed client-side** and re-checks the login.
   - Writes the tags `DbRoleProvisioned=true`, `DbRoleProvisionedAt=<UTC>` and `DbRoleName=<role>` in **one `TagResource` call**. `UpdateSecret` cannot set tags.
   - Existing correct tags are left alone, so the original timestamp is kept.
   - If tagging fails, the run fails (`MIGRATION_RUN_FAILED`). Re-running completes it.

`{"dry_run": true}` reports pending migrations and role/tag state without writing anything.

## Deploy (owner runs; GovCloud writes are manual)

```bash
backend-lambdas/db-migrate/build.sh                 # package -> infra/backend/.terraform-build/db-migrate-pkg
cd infra/backend
terraform plan  -target=aws_lambda_function.db_migrate -target=aws_iam_role_policy.db_migrate
terraform apply -target=aws_lambda_function.db_migrate -target=aws_iam_role_policy.db_migrate
```

Expect **4 to add**: the log group, role, policy and function. Use `-target` so
this does not also apply the unrelated `aws_db_parameter_group.main`
`apply_method` drift, which a plan shows as 1 to change (same values, apply
method only). That drift is handled separately.

## Run

```bash
aws lambda invoke --function-name bis3-defense-db-migrate \
  --cli-binary-format raw-in-base64-out --payload '{"dry_run": true}' /dev/stdout
aws lambda invoke --function-name bis3-defense-db-migrate /dev/stdout
```

Check:
- The report shows 5 migrations applied, and each role as `password: set` and `tags: set`.
- Each secret's tags: `aws secretsmanager describe-secret --secret-id bis3-defense/dev/rds/audit_app --query Tags`, and the same for `poam_app` and `sprs_app`.
- The RDS postgres log shows `ALTER ROLE … 'SCRAM-SHA-256$…'` and no plaintext password.

A second run should report `applied: []` and each role as `unchanged/present`.

## After Phase A

- Rotation can now be enabled. Redeploy `secrets-rotation` with `EnableRotationSchedules=true`, which the standing rule in `docs/operations/runbook.md` requires.
- The data Lambdas can connect as their roles.

## Teardown (do this once Phase A is verified)

The function holds read access to the **RDS master secret**, so it shouldn't
stay deployed.

```bash
cd infra/backend
terraform destroy -target=aws_lambda_function.db_migrate -target=aws_iam_role_policy.db_migrate \
  -target=aws_iam_role.db_migrate
```

- Keep the log group for its 365-day retention, as audit evidence of the run.
- Keep `migration-lambda.tf` in the repo. For future migrations, add `NNN_*.sql`, then re-apply, run and tear down again.
- The secrets' tags and `schema_migrations` persist; they are the record of what ran.
