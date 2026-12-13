# Supabase → GovCloud Frontend Migration

**Status**: In progress, scaffolding phase. Started 2026-12-12.
**Target completion**: Q1 2027 (post 24-day Dec sprint).
**Driver**: Pay-for-what-you-use — GovCloud infra already running, Supabase
has never been live. Consolidate on the backend that actually matches the
compliance story (Cognito pool us-gov-west-1_0VaQnbcFH, RDS csrmfc-db-prod,
18 Lambdas on python3.12, SES verified).

## Current state

**Frontend** still references Supabase:

| File | What it does today | Target |
|---|---|---|
| `src/supabase.js` | Supabase client + per-table CRUD | DELETE |
| `src/security/auditLogger.js` | Writes audit entries to Supabase `audit_log` table in prod path | POST to `/api/audit` via `apiClient.js` |
| `src/services/poamService.js` | localStorage-only today; Supabase path gated | POST/GET via `/api/poam/*` |
| `src/components/SPRSCalculator.jsx` | Imports `loadSprsAssessment`/`saveSprsAssessment` from supabase.js | Call `/api/sprs/*` |
| `src/components/Auth.jsx` | `SUPABASE_CONFIGURED` was the live-mode gate | **Done 2026-12-12**: now `BACKEND_CONFIGURED` keyed on Cognito + API_URL |

**Backend** already provisioned per `/areas/csrmfc-ai.md`:
- Cognito pool `us-gov-west-1_0VaQnbcFH` client `anrf7jlfgfevp7c6esu705p7k`
- RDS `csrmfc-db-prod.coyzcgb38z1m.us-gov-west-1.rds.amazonaws.com` (Postgres 15.17)
- 18 Lambdas on python3.12, all behind FIPS endpoints via `AWS_USE_FIPS_ENDPOINT=true`
- Shared Lambda layer `bis3-defense-shared v2`; WebAuthn layer `bis3-defense-webauthn:3`
- SES `csrmfc.com` verified

**Not yet wired** (blocker — needs Fredrick's hands on AWS + Terraform):
- API Gateway routes per CRUD surface
- Cognito authorizer attached to API Gateway
- CORS config for frontend origin
- RDS schema migrations for POAM/audit/SPRS tables

## Migration steps

1. ✅ **BACKEND_CONFIGURED gate** (commit 2026-12-12) — Auth.jsx now checks Cognito+API env vars instead of Supabase. Alias kept so old imports still resolve.
2. ⏳ **API client scaffold** — `src/api/apiClient.js` fetch wrapper with JWT injection + auto-refresh on 401.
3. ⏳ **Cognito client scaffold** — `src/auth/cognitoClient.js` wrapping `amazon-cognito-identity-js`. Use USER_PASSWORD_AUTH flow (skip SRP — in the 4 UNVALIDATED FIPS crypto gaps per 2026-09-12 inventory).
4. ⏳ **Backend infra** (Fredrick): API Gateway routes, Cognito authorizer, CORS, RDS schema. Terraform changes only.
5. ⏳ **Auth.jsx migration** — swap demo-login handlers for Cognito calls when `BACKEND_CONFIGURED`.
6. ⏳ **auditLogger.js migration** — POST to `/api/audit` instead of Supabase.
7. ⏳ **poamService.js migration** — CRUD against `/api/poam/*`.
8. ⏳ **SPRSCalculator.jsx migration** — `/api/sprs/*` endpoints.
9. ⏳ **Delete supabase.js** + remove `@supabase/supabase-js` from package.json.
10. ⏳ **Integration tests** against dev Cognito + staging API.

## Standing guardrails

- No agent touches GovCloud Terraform apply or Lambda deploys — all backend work manual.
- Every migrated module keeps a `!BACKEND_CONFIGURED` fallback to localStorage demo mode so the app runs during the migration.
- Commits are per-module so you can revert any single step cleanly.
