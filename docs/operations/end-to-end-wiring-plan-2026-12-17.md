# End-to-End Wiring Plan (2026-12-17)

**Goal:** a signed-in user (Cognito, MFA) uses the SPA at `staging.csrmfc.com`;
the SPRS, POAM and audit data round-trips through API Gateway, Lambda and RDS
instead of falling back to `localStorage`.

**Method:** a read-only audit on 2026-12-17. It covered Lambda configuration,
Secrets Manager metadata (key names only), RDS events, CloudTrail, RDS
pgaudit logs, Cognito, API Gateway, the live site, GitHub secret names and
local env files. Nothing was changed.

## 1. Audited state vs. assumptions

| # | Assumed | Actual (verified) |
|---|---|---|
| 1 | Data Lambdas have placeholder `DbHost` / `DbSecretArn` | **Not placeholders.** `bis3-defense-{audit-logs,poam,sprs}` (deployed 2026-12-13) have `DB_HOST` equal to the live `csrmfc-dev` endpoint, `DB_SECRET_ARN` pointing at `bis3-defense/dev/rds/{role}`, `DB_NAME=csrmfc`, `EXPECTED_DB_ROLE` set, and `ALLOWED_ORIGINS=https://staging.csrmfc.com`. |
| 1b | (not assumed) | **The Lambdas have never been invoked.** CloudWatch Invocations = 0 since 2026-12-01, and none of the three log groups exists. The SAM roles have only `CreateLogStream`/`PutLogEvents`, not `CreateLogGroup`, so **the first invocations would log nowhere** (AU-2/AU-12 gap). |
| 2 | Migrations 001–003 not applied | **Confirmed not applied, including 004–005.** `csrmfc-dev` is a **new, empty** instance: per CloudTrail it was created by `CreateDBInstance`, not a snapshot restore, at 2026-12-13 16:17Z, after `csrmfc-db-prod` was deleted. pgaudit (`log=all`) and `log_statement=ddl` have been on since creation, and 14 days of postgres logs contain **0** matches for `CREATE ROLE`, `audit_app`, `audit_log`, `poam`, `sprs` or `schema_migrations`. **The `audit_app`/`poam_app`/`sprs_app` roles do not exist in the DB.** |
| 3 | App secrets don't exist | **They exist.** They were created 2026-12-13 15:22Z by `02-create-secrets.sh`, *before* the DB was recreated. Each holds only `username`/`password`, and those passwords match nothing in the current DB. No rotation is configured (PR #23 is held). |
| 4 | No Cognito test user | Pool `csrmfc-users` has MFA **ON** and six groups (`ISSMs`, `ISSOs`, `SCAs`, `SysAdmins`, `Admins`, `Viewers`). It has **1 CONFIRMED user, created 2026-04-26, in no groups**. There is no dedicated test user. Client `csrmfc-web` has SRP, USER_PASSWORD, CUSTOM_AUTH and REFRESH flows and no client secret. |
| 5 | `.env.local` has real `VITE_*` values | **No `.env.local` exists** (only `.env.example`). **GitHub has 0 repo secrets**, so the production build runs with empty `VITE_COGNITO_POOL_ID` / `VITE_COGNITO_CLIENT_ID` / `VITE_API_URL` and no backend is configured. `VITE_AWS_REGION` defaults to `us-gov-west-1` in code. |
| 6 | Routes return 401 | `/audit`, `/poam`, `/sprs/{id}` and `/_health` all return 401 on `csrmfc-api-dev` stage `dev`, so the authorizer is healthy. A bare `/sprs` returns 403 "Missing Authentication Token", which is correct because only `/sprs/{system_id}` has methods. `/feeds/threat-intel` returns 403 because it isn't deployed yet (Dec 20). |
| 7 | (not assumed) | **`staging.csrmfc.com` serves the "Coming Soon" stub**: API Gateway → `bis3-defense-frontend-stub`. CI syncs the SPA to S3 bucket `bis3-defense-app-staging`, but **nothing serves that bucket**. |
| 8 | (not assumed) | **There is no route from a `csrmfc.com` hostname to the data API.** The CSP `connect-src` allows only `*.csrmfc.com` plus Cognito FIPS. `api.staging.csrmfc.com` maps to the Terraform *auth* API, not to the SAM data gateway `csrmfc-api-dev`, which hosts `/audit`, `/poam` and `/sprs`. The SPA calls Cognito directly for auth and `VITE_API_URL` for data. |
| 9 | (not assumed) | **There is no operator network path to RDS.** It is private, with no bastion, no SSM-managed instance, and no SSM VPC endpoints. `04-apply-migrations.sh` expects `PGHOST_OVERRIDE`, which implies a tunnel that doesn't exist. |

## 2. Work plan

Legend: **TF** = Terraform PR, then the owner applies. **SAM** = `sam deploy`.
**CLI** = the owner runs the AWS CLI. **PR** = code change. **Manual** = console or human check.

| Step | What | Type | Depends on | Est. |
|---|---|---|---|---|
| **A. Prerequisites (code; no prod impact until applied)** |||||
| A1 | **DB access path for migrations.** Recommended: a one-off `db-migrate` Lambda in the private subnets. It reads the RDS-managed master secret, applies `001`–`005` from the package, then sets each app role's password from its secret. It needs no inbound path and is repeatable and auditable. The alternative is a temporary SSM-managed EC2 instance with port forwarding, torn down afterwards; it is faster to stand up but is a bastion while it lives. | PR (+TF/SAM) | – | 3–4 h |
| A2 | **Keep passwords out of logs.** With `pgaudit.log=all`, `log_parameter=1` and `log_statement=ddl`, `ALTER ROLE … PASSWORD '<plaintext>'` (as in `04-apply-migrations.sh`) writes the password into CloudWatch. Send a client-computed **SCRAM-SHA-256 verifier** instead of plaintext. | PR | – | 1 h |
| A3 | **Pre-create log groups** `/aws/lambda/bis3-defense-{audit-logs,poam,sprs}` (KMS, 365 days). The SAM roles cannot create them. | TF | – | 30 min |
| A4 | **Data API on a CSP-allowed host.** Add a base-path mapping (e.g. `data` → `csrmfc-api-dev`/`dev`) on `api.staging.csrmfc.com`. Verify that a named base path can coexist with that domain's existing root mapping; if not, use a new `data.staging.csrmfc.com` domain (check ACM coverage). Confirm the SAM `OPTIONS` mocks return `https://staging.csrmfc.com`. | TF | – | 1–2 h |
| A5 | **Serve the SPA** from `bis3-defense-app-staging` at `staging.csrmfc.com`: an API Gateway S3 integration (`/{proxy+}`, `index.html` fallback, binary media types, security headers), replacing the stub. CloudFront isn't available in GovCloud. | TF | – | 0.5–1 day |
| **B. Database (owner runs)** |||||
| B1 | Deploy A1, then run migrations `001`–`005` as master | SAM/CLI | A1, A2 | 30–45 min |
| B2 | Set the `audit_app`/`poam_app`/`sprs_app` passwords from the existing secrets (SCRAM verifier, per A2) | CLI | B1 | 15 min |
| B3 | Verify tables, role grants, `REVOKE DELETE/TRUNCATE` on `audit_log`, the hash-chain trigger (004), and `SECURITY DEFINER` on `next_poam_number` (005) | CLI | B2 | 20–30 min |
| B4 | Check the postgres log group for leaked plaintext passwords; if any are found, rotate and treat them as disclosed | Manual | B2 | 15 min |
| **C. Backend smoke test (owner runs)** |||||
| C1 | Create a dedicated test user: `admin-create-user`, add to `ISSMs`, set a permanent password, enrol TOTP (MFA is ON) | CLI | – | 30 min |
| C2 | Get tokens via `initiate-auth` (USER_PASSWORD_AUTH) plus `respond-to-auth-challenge` (SOFTWARE_TOKEN_MFA). Confirm whether the authorizer expects the ID token or the access token. | CLI | C1 | 15–30 min |
| C3 | Call `POST`/`GET /audit`, `POST`/`GET /poam` and `PUT`/`GET /sprs/{id}` with the token. Each log must show `DB connection opened as role '<app role>'`. | CLI | A3, B2, C2 | 30–60 min (assumes some debugging on first run) |
| **D. Frontend wiring** |||||
| D1 | Set GitHub secrets `VITE_COGNITO_POOL_ID`, `VITE_COGNITO_CLIENT_ID` and `VITE_API_URL` (the A4 URL). This turns off demo paths in production builds. | Manual | A4 | 10 min |
| D2 | Trigger the frontend deploy. The guard must pass. | CI | D1, A5 | 15 min |
| D3 | End-to-end UI test: log in with MFA, save SPRS, clear `localStorage`, reload. The data must come back from the API. Repeat for POAM, and check that audit entries are written. | Manual | C3, D2 | 1 h |
| **E. Rotation (PR #23)** |||||
| E1 | Dec 19: merge #23, then the auth-login smoke test | PR | – | per plan |
| E2 | Dec 20: `--add-rotation-fields`, SAM redeploy of the 3 data Lambdas, targeted TF apply | CLI/SAM/TF | **B2** | per plan |

**Critical path:** A1 + A2 → B1–B3 → C1–C3 gives a working backend, about **1.5 days**
including reviews. Adding A4 + A5 → D1–D3 for a working UI makes it about **3 days**
total. Per the security-review pattern, each code step is its own PR.

## 3. Risk flags

1. **The rotation order depends on B.** PR #23 rotates secrets whose DB roles don't exist yet. The first rotation (~2027-01-19) will fail unless B1–B2 finish first. Also, the AWS rotation function's `ALTER USER … PASSWORD` may be captured by pgaudit (`log_parameter=1`) on every rotation. Verify this on the first rotation, and if it is logged, exclude the rotation user from statement logging.
2. **Passwords in logs (A2/B4).** Plaintext role passwords in CloudWatch would be an IA-5/AU-9 finding. Fix before B2.
3. **Silent logging gap (A3).** Without pre-created log groups, the first production invocations leave no audit trail.
4. **A5 replaces what `staging.csrmfc.com` serves.** Plan it as a maintenance-window change with a rollback to the stub stage.
5. **D1 is a production behaviour change.** Once the secrets are set, every frontend build requires the backend, and localStorage stops being primary for these services.
6. **The A1 migrate Lambda uses master credentials.** Give it least privilege: the master secret only, no API route, invoked manually, and deleted or disabled after use.
7. **`ALLOWED_ORIGINS`** must stay `https://staging.csrmfc.com`. The production domain cutover (Phase 7) must update it together with the CSP.

## 4. Side findings (not on the critical path)

- `bis3-defense/staging/rds/master` holds only a placeholder; it is already in the backlog for cleanup.
- GitHub environments `Preview` and `Production`, with `vercel[bot]` deployment records from April 2026, remain from the Vercel integration that was removed on 2026-12-12. Delete them as hosting-policy cleanup.
- The pre-existing Cognito user (2026-04-26) belongs to no group. Confirm its owner and purpose, or disable it.
- RDS has IAM database auth enabled, but nothing uses it.

Signed-off-by: solo-developer self-review (standing rule), pending owner review.
