# scripts/deploy — Deploy-Day Automation

8-phase scripted procedure for deploying CSRMFC AI to GovCloud staging.
Pairs with `docs/operations/DEPLOY-DAY-CHECKLIST.md` for the written
procedure; this directory is the executable version.

## Design rules

- **GovCloud writes stay manual.** Scripts that trigger Terraform apply,
  Lambda SAM deploy, or Cognito/IAM writes **print the command** and stop.
  You review and run. Scripts that do safe/local work (generate secrets,
  build Lambdas, run migrations through psql, verify) run end-to-end.
- Every phase sources `lib/common.sh` for shared helpers (color output,
  config loading, AWS auth check, confirm prompts).
- Config comes from `config.env` (gitignored) — copy from
  `config.env.example` and fill in your environment.
- Scripts are idempotent where they can be. Re-running Phase 2 won't
  overwrite existing secrets. Re-running Phase 4 won't re-apply
  migrations that already ran.

## One-time setup

```bash
cd scripts/deploy
cp config.env.example config.env
# edit config.env — fill in SHARED_API_ROOT_RESOURCE_ID (blank until known)
chmod +x *.sh lib/common.sh
```

Check `.gitignore` excludes:
- `scripts/deploy/config.env`
- `scripts/deploy/.secret-arns.env`

## The 8 phases

| # | Script | Mode | Writes to GovCloud? |
|---|---|---|---|
| 0 | `00-preflight.sh` | FULL AUTO | No (read + build + pytest) |
| 1 | `01-iam-reconcile.sh` | SEMI AUTO | Prints `terraform apply` |
| 2 | `02-create-secrets.sh` | FULL AUTO | **Yes** — Secrets Manager only |
| 3 | `03-rds-import.sh` | SEMI AUTO | Takes snapshot (auto), prints import + apply |
| 4 | `04-apply-migrations.sh` | FULL AUTO | **Yes** — psql migrations only |
| 5 | `05-lambda-redeploy.sh` | SEMI AUTO | Prints `sam deploy` commands |
| 6 | `06-trigger-frontend-ci.sh` | FULL AUTO | **Yes** — git push only |
| 7 | `07-domain-migration.sh` | SEMI AUTO | Prints ACM/DNS/Cognito updates |
| 8 | `08-verify.sh` | FULL AUTO | No (read-only verification) |

**FULL AUTO** = runs end-to-end, prompts before destructive steps.
**SEMI AUTO** = does safe prep (snapshots, builds, plan generation),
then prints the exact command for you to run.

## Running the procedure

```bash
./00-preflight.sh         # must pass before proceeding
./01-iam-reconcile.sh     # review plan, run terraform apply when ready
./02-create-secrets.sh    # writes per-role secrets, stores ARNs
./03-rds-import.sh        # snapshots RDS, prints import + apply commands
./04-apply-migrations.sh  # runs 001-005 migrations + sets per-role passwords
./05-lambda-redeploy.sh   # builds, prints sam deploy commands
./06-trigger-frontend-ci.sh  # pushes empty commit, watches run
./07-domain-migration.sh  # ACM + DNS + Cognito updates (walks you through)
./08-verify.sh            # final verification
```

## Dec 20 maintenance orchestrator (`12-dec20-maintenance.sh`)

This is a single interactive run of the Dec 20 work, organized as groups A through J. There is no Group H: the KMS alias it would have renamed never existed. Every Terraform plan and CloudFormation changeset is shown and needs a confirm before it is applied. Nothing is auto-applied.

```bash
./12-dec20-maintenance.sh --dry-run          # plans + read-only checks; prints every write
./12-dec20-maintenance.sh                    # A, B, C ... then STOPS after C (see below)
./12-dec20-maintenance.sh --smoke-login      # auth-login smoke test only
./12-dec20-maintenance.sh --resume-from D    # after PR #25 is merged and CI-deployed
./12-dec20-maintenance.sh --only J           # re-run a single group
```

- **Stop after Group C.** Once the migrations are done and the secrets are tagged, the script exits with instructions. You admin-merge PR #25, wait for the CI backend deploy, run `--smoke-login`, then `git pull` and `--resume-from D`. The script never merges PRs.
- **Migrations.** `04-apply-migrations.sh` (psql) is superseded for Dec 20. There is no network path from a workstation to RDS. Group C uses the in-VPC `bis3-defense-db-migrate` Lambda instead (see its `DEPLOY.md`).
- **Audit log.** `docs/audits/deploy-day-dec20-<timestamp>.log` is mode 600 and gitignored. The account ID and email addresses are redacted as the log is written. Secret values are never read into it: checks print key names only. For authenticated smoke tests, see `SMOKE_JWT` in `docs/operations/runbook.md`.
- **Exits.** On any failure, the script prints `RESUME WITH: --resume-from <group>`.

## Rollback

Each phase has rollback notes in `docs/operations/DEPLOY-DAY-CHECKLIST.md`.
Phase 3 takes a pre-import RDS snapshot automatically — restore from that
if migrations misbehave. Phase 2 secrets are safe to leave (not referenced
until Phase 5 deploys reference them).

## Files written during a run

- `.secret-arns.env` (mode 600, gitignored) — Phase 2 writes, Phase 4 + 5
  read. Holds `SECRET_ARN_AUDIT_APP`, `SECRET_ARN_POAM_APP`,
  `SECRET_ARN_SPRS_APP`.
- Terraform plan files under `infra/*/` — reviewed before apply.
- `/tmp/claude-0/s/.../scratchpad/verify.out` — Phase 8 per-check output.

## Compliance mapping

- **C-3** (per-role DB creds): Phase 2 + Phase 4 + Phase 8 step 8
- **H-4** (RDS in Terraform state): Phase 3
- **M-2** (SECURITY DEFINER + RLS): Phase 4 verification queries
- **IA-5, AC-6**: Phase 2 tags every secret with Compliance=C-3,IA-5,AC-6
- **AU-9** (audit immutability): Phase 8 step 5 (S3 Object Lock COMPLIANCE)
- **AU-12** (audit log receipt): Phase 8 step 4 (CloudWatch streams)

See `docs/audits/REMEDIATION-SUMMARY-2026-12-13.md` for full finding
closure evidence.
