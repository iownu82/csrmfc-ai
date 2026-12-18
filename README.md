# CSRMFC AI

Compliance and risk management platform (800-53 / CMMC / CSRMC) for the
defense industrial base. Built and hosted **only** in AWS GovCloud
(us-gov-west-1).

> [!WARNING]
> **Do not deploy this application to Vercel, Netlify, Cloudflare, commercial
> AWS, or any other commercial host or CDN, including for previews or demos.**
> Those services are outside the GovCloud / FedRAMP authorization boundary.
> A 2026-12-12 Vercel preview deployment was logged as a scope incident.
> See [`docs/hosting-policy.md`](docs/hosting-policy.md) for the policy, the
> allowed hosting surfaces, and the incident log. The frontend deploy guard
> fails any bundle that references a commercial host.

## Architecture

| Layer | Implementation | Source |
|---|---|---|
| Frontend | React 18 + Vite SPA, synced to GovCloud S3 by CI | `src/`, `.github/workflows/deploy-frontend.yml` |
| Frontend entry | API Gateway custom domain (CloudFront is not available in GovCloud). Terraform currently wires it to a Lambda stub; S3-backed serving of the SPA is still to come | `infra/frontend/` |
| API | Shared REST API Gateway with a Cognito User Pools authorizer on every method except CORS preflight | `backend-lambdas/_shared/infra/api-gateway.yaml` |
| Compute | Python 3.12 Lambdas on arm64, in private VPC subnets, with a DLQ and X-Ray, using FIPS endpoints | `backend-lambdas/<name>/template.yaml` (SAM) |
| Auth | Cognito User Pool with MFA; the browser talks only to Cognito FIPS endpoints and our API | `infra/foundation/cognito.tf` |
| Data | RDS PostgreSQL (TLS, per-role Secrets Manager credentials) and DynamoDB | `infra/backend/` |
| Keys and secrets | Platform KMS CMK and Secrets Manager | `infra/foundation/` |
| Monitoring | WAF logging, AWS Config, GuardDuty, alarms, AWS Backup | `infra/polish/` |
| CI/CD | GitHub Actions federated by OIDC (no long-lived AWS keys) | `infra/cicd/`, `.github/workflows/` |

### Terraform stacks

Each stack keeps its own state key in the shared, versioned, Object-Locked
state bucket. Apply them in this order:

1. `infra/bootstrap/` creates the state bucket and lock table.
2. `infra/foundation/` creates KMS, Cognito, IAM, log groups and secrets.
3. `infra/cicd/` creates the GitHub OIDC provider and the deploy roles.
4. `infra/backend/` creates the VPC, NAT, endpoints, RDS, DynamoDB, WAF and the backend API.
5. `infra/frontend/` creates the SPA bucket, its API Gateway entry, ACM and WAF.
6. `infra/polish/` adds Config, GuardDuty, alarms, backup and WAF logging.

Always run `terraform plan` and review it before `apply`. Changes that write
to GovCloud are applied by hand by the operator, never by automation.

### Lambda stacks (SAM)

`audit-logs`, `poam`, `sprs` and `threat-intel-feed` are SAM stacks on the
shared API Gateway. Each one has a `DEPLOY.md` with its exact
`sam build` / `sam deploy` steps:

- [`backend-lambdas/audit-logs/DEPLOY.md`](backend-lambdas/audit-logs/DEPLOY.md)
- [`backend-lambdas/poam/DEPLOY.md`](backend-lambdas/poam/DEPLOY.md)
- [`backend-lambdas/sprs/DEPLOY.md`](backend-lambdas/sprs/DEPLOY.md)
- [`backend-lambdas/threat-intel-feed/DEPLOY.md`](backend-lambdas/threat-intel-feed/DEPLOY.md)

After a new route is added, create an API Gateway stage deployment so it is
published. The other Lambdas are code-only updates handled by
`.github/workflows/deploy-backend.yml`.

## Quickstart

### Local development

```bash
npm ci
VITE_DEMO_MODE=1 npm run dev   # local demo build with sample data and demo login
npm test                       # frontend unit tests
npm run build                  # production-shaped build (demo code and fixtures stubbed out)
```

Backend tests:

```bash
cd backend-lambdas
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements-test.txt
python -m pytest -m "not network"
```

Demo mode is for local development and labeled GovCloud demo environments
only. Production builds can never enable it; see
[`docs/demo-mode.md`](docs/demo-mode.md).

### GovCloud deployment

Deployment is a scripted, phased procedure. Scripts that write to GovCloud
print the command and stop so the operator can review it and run it by hand.

```bash
cd scripts/deploy
cp config.env.example config.env   # fill in your environment (gitignored)
./00-preflight.sh                  # must pass before anything else
./01-iam-reconcile.sh              # CI/CD IAM (terraform, operator applies)
./02-create-secrets.sh             # per-role DB credentials in Secrets Manager
./03-rds-import.sh                 # RDS snapshot + Terraform import
./04-apply-migrations.sh           # database migrations
./05-lambda-redeploy.sh            # sam build; prints sam deploy commands
./06-trigger-frontend-ci.sh        # frontend deploy via CI
./07-domain-migration.sh           # ACM / DNS / Cognito updates
./08-verify.sh                     # read-only verification
```

- [`scripts/deploy/README.md`](scripts/deploy/README.md) describes each phase, its mode and rollback.
- [`docs/operations/DEPLOY-DAY-CHECKLIST.md`](docs/operations/DEPLOY-DAY-CHECKLIST.md) is the written procedure, with verification and rollback for each step.

The frontend deploys automatically when changes to `src/`, `public/`,
`index.html` or `vite.config.js` merge to `main`. Before syncing to S3, CI
builds the bundle and runs the deploy guard, which checks for a CSP and for
leaked demo credentials, fixtures, banned names and commercial endpoints or
hosts.

## CI and merge requirements

`main` is protected. Pull requests must pass `npm test`,
`pytest (backend lambdas)` and `security gate (required check)`. The gate
aggregates gitleaks, pip-audit, npm audit and tfsec. See
[`.github/workflows/security.yml`](.github/workflows/security.yml).

## Further documentation

- [`docs/README.md`](docs/README.md): documentation index (architecture, compliance, operations, ADRs)
- [`docs/hosting-policy.md`](docs/hosting-policy.md): hosting scope policy and incident log
- [`docs/operations/security-response-runbook.md`](docs/operations/security-response-runbook.md)
- [`SECURITY.md`](SECURITY.md): security notes
