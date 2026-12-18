# CSRMFC AI: Operations Runbook

Recurring operational duties and standing rules. Procedures for specific
deploys live in `scripts/deploy/README.md`,
`docs/operations/DEPLOY-DAY-CHECKLIST.md` and each Lambda's `DEPLOY.md`.

## Standing rules

| Rule | Why | Enforced by |
|---|---|---|
| A Secrets Manager rotation schedule may only be enabled on an app DB secret that carries `DbRoleProvisioned=true` (plus `DbRoleProvisionedAt`, `DbRoleName`). | Postgres can't tell a single-user rotator "role missing" apart from "wrong password". Rotating before the role exists would fail or diverge. | The migration Lambda (`backend-lambdas/db-migrate`) sets the tags. `EnableRotationSchedules` defaults to `false`. The rotation handler checks the tags at every step (`ROTATION_GUARD_SKIPPED_MISSING_TAG`). |
| No plaintext password in any `ALTER ROLE` / `CREATE ROLE`. Send client-computed SCRAM-SHA-256 verifiers only. | pgaudit `log=all` and `log_statement=ddl` write statement text to CloudWatch (IA-5, AU-9). | The rotation Lambda and the migration Lambda, each covered by an integration test that checks the server log. |

## Schema migrations

- Use `bis3-defense-db-migrate` (`backend-lambdas/db-migrate/DEPLOY.md`) to deploy it, run it, and **tear it down** afterwards. It holds read access to the RDS master secret.
- Never edit a migration file after it has been applied. Add a new `NNN_*.sql` instead; the runner refuses sha256 drift.

## Annual reviews

| Item | Owner | Due | What to check |
|---|---|---|---|
| `backend-lambdas/secrets-rotation` (in-house rotation Lambda, replaces the AWS SAR app) | CTO | Every December (first: 2027-12) | psycopg pin and CVEs; Lambda runtime support window; changes to the Secrets Manager rotation contract; IAM scope still minimal; run the integration tests; review a year of `ROTATION_*` / `DB_AUTH_RETRY*` log markers. |
