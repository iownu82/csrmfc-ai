# CSRMFC AI — Security & Compliance Audit

**Date:** 2026-12-12
**Scope:** Full stack audit at tag `v1.10-govcloud-baseline` (branch `fix/nessus-importer-compliance`)
**Auditor:** AI security review (read-only)
**Reader:** Fredrick Ballard (CTO, BIS3 LLC — owner)

---

## Executive Summary

CSRMFC AI's GovCloud architecture is directionally correct and in many places thoughtfully built. The three new backend Lambdas (`audit-logs`, `poam`, `sprs`) parameterize queries, pull tenant_id and actor from verified JWT claims (not from the request body), cap payload sizes, soft-delete rather than hard-delete, and document their NIST SP 800-53 control mapping in each docstring. Cognito is wired for TOTP MFA with a 15-character password policy and a 24-password history. The API Gateway, Lambdas, Secrets Manager, and RDS are all intended to live in `us-gov-west-1` with a FIPS Secrets Manager endpoint. Good bones.

But — and this is where honesty earns its keep — the product as it stands on disk tonight is **not** shippable to a paying DoD/DIB customer, and there is at least one finding that would also sink a demo if it were pointed at live infrastructure. I identify **five CRITICAL findings**, several of which contradict control claims in the docstrings and either defeat Fred's own AU-9 architecture, grant implicit production access to anyone with the demo page, or outright break the live-mode auth path so the Lambdas never accept a real request from the SPA.

The most load-bearing problems are concentrated in three places: (1) **hard-coded demo credentials + hard-coded MFA code `000000`** that are always displayed and always accepted regardless of `BACKEND_CONFIGURED`, which makes any deployment of the current SPA bundle a free ISSM login for the world; (2) a **token-use mismatch between `cognitoClient.js` and `cookies.py`** — the SPA sends the access token in `Bearer` and the backend parses `Bearer` as an id token and rejects it — which means no real-mode API call succeeds today; and (3) the **AU-9 "append-only at DB layer" claim is not actually in effect**, because the Lambdas all connect as the RDS MASTER user and never log in as the `audit_app`/`poam_app`/`sprs_app` roles whose REVOKE grants are written into the migrations.

Secondary but still ding-worthy: the frontend's **audit-log SHA-256 hash chain is documented but nowhere implemented**; `CORS: *` is baked in; 8 npm vulnerabilities (5 high) from the Vite 5.4.2 + browserslist chain remain unpatched; python-jose 3.3.0 is an EOL JWT library with an unpatched algorithm-confusion CVE track; **no RDS Terraform exists** so storage encryption, backup retention, Multi-AZ, deletion protection, and `rds.force_ssl` are not managed as code; and the repo contains **5,697 tracked `node_modules/` files** plus a long trail of `.bak` / `.backup_*` / `.pre-*-fix.bak` artifacts that a 3PAO would list on page one of the SCA report.

My bottom line for Fred: the GovCloud architecture is the right bet and most of the new backend code is good. But the SPA-side demo surface, the token-use bug, the master-role DB connection, and the missing hash chain each individually fail a FedRAMP-High baseline question. All four are fixable in hours, not weeks, and I lay out the fix order below.

## Verdict for customer-ready assessment

- **Shippable to a paying DoD/DIB customer today?** **NO.** Five critical findings; the current bundle hands anyone ISSM-level access via the `admin@ballardis3.com` / `DemoAdmin2026` / `000000` triple.
- **Shippable to a demo-only audience today?** **YES, with caveats** — demo works end-to-end against localStorage, but only if the SPA is shown with `BACKEND_CONFIGURED=false` (demo mode) AND you explicitly tell the viewer the login is simulated. Showing the live backend path will fail silently on 401 because of the access-token/id-token mismatch (C-2 below).
- **Time to production-ready estimate:** ~**32–48 engineering hours** of focused work to clear CRITICAL + HIGH, plus the AWS provisioning work (RDS/WAF/GuardDuty/Config) that's partly scaffolded in `infra/polish/` but not applied. Specific priority list at the end.

---

## CRITICAL findings — MUST fix before any customer touches it

### **C-1. Hard-coded demo credentials and hard-coded MFA code are always active** — `src/components/Auth.jsx:12-42, 162-188, 335-370`

**Severity:** CRITICAL.
**Description:** `Auth.jsx` defines three in-code demo accounts with plaintext passwords and MFA code:

```
DEMO.email    = 'admin@ballardis3.com'   pass = 'DemoAdmin2026'   mfa = '000000' role = 'issm'
DEMO_SA.email = 'sysadmin@ballardis3.com' pass = 'DemoAdmin2026'   mfa = '000000' role = 'sysadmin'
DEMO_ISSO.email = 'isso@ballardis3.com'   pass = 'DemoAdmin2026'   mfa = '000000' role = 'isso'
```

The `doLogin` handler routes the Cognito path **only when `BACKEND_CONFIGURED && !isDemoEmail`** (Auth.jsx:127). For a demo-matching email the Cognito step is skipped and the legacy path accepts the hard-coded password. `doMFA` (`Auth.jsx:174-184`) accepts the string `"000000"` without any environment gate. The MFA screen (`Auth.jsx:395`) prints `DEMO CODE: 000000` as UI copy.

**Impact:**
- Any copy of the production SPA bundle logged against a real backend still accepts the demo logins because the live-mode check in `doLogin` short-circuits to the demo path for demo-matching emails *even when `BACKEND_CONFIGURED` is true*.
- IA-2 (MFA), AC-6 (least privilege), IA-5 (authenticator management), and IA-11 all fail in a 3PAO interview the moment the assessor opens DevTools.
- If any customer sees this code, they will walk. This is a sales-killer if a prospect does code review.

**Remediation:**
1. Gate the entire demo login UI and `doLogin` demo-path branch on `!BACKEND_CONFIGURED` or a build-time `__DEMO_MODE__` flag set in `vite.config.js`. Strip the demo constants from production builds via `define` so they aren't in the shipped bundle.
2. Delete the hard-coded MFA code accept path from `doMFA` when not in demo mode. In live mode, MFA is handled by Cognito's `mfaRequired` challenge in `cognitoClient.signIn` (the branch currently rejects with `new Error('MFA_REQUIRED')` and never resolves it — build out the Cognito TOTP response flow).
3. Rotate the `DemoAdmin2026` password in every environment where it was ever valid, including any Cognito test users seeded with it.

**Estimate:** 3–4 hours (demo gate + Cognito MFA challenge handler + bundle verification).

---

### **C-2. Live-mode SPA cannot authenticate to the new Lambdas — access token sent in `Bearer`, backend parses `Bearer` as id token**

**Affected:** `src/auth/cognitoClient.js:167-173`, `backend-lambdas/_shared/cookies.py:226`, every `handle_*` → `_verify_caller`.

**Description:**
- `cognitoClient.wireApiClient()` wires the token provider to return the **access token** (`s?.accessToken`, line 170).
- `apiClient.request` sends it as `Authorization: Bearer <access>` and omits cookies (`credentials: 'omit'`).
- `extract_auth_token` in `cookies.py:226` treats the `Bearer` token as the id token:
  ```
  id_token     = bearer_token or cookies.get(ID_TOKEN_COOKIE)
  access_token = cookies.get(ACCESS_TOKEN_COOKIE)
  ```
- Every Lambda handler calls `_verify_caller`, which prefers `id_token` and calls `verify_id_token` → `verify_token(... expected_use="id")`. The token's `token_use` claim is `"access"`, so verification raises `Wrong token type (expected 'id', got 'access')` → 401 response.

**Impact:** 100% of real-mode requests to `/audit`, `/poam`, `/sprs` return 401. The Lambdas look healthy; the SPA silently fails over to localStorage because `poamService` and friends have fallback branches (`API create failed, writing to localStorage`). A 3PAO or customer POC flipping env vars to live mode will see data only in the browser and no RDS writes — and because the frontend swallows the failure as a warning, you may not notice.

**Remediation (choose one):**
A. Switch `cognitoClient.wireApiClient` to return `idToken` (`s?.idToken`), and keep backend `_verify_caller` as-is. This is the one-line fix and it's the right call — the backend relies on `custom:tenant_id` and `custom:role` which only exist in the id token.
B. Alternatively: change backends to prefer the access token when `Authorization: Bearer` is present AND the token's `token_use` is `access`. More invasive.

**Recommend (A).** Change `cognitoClient.js:170` to `return s?.idToken || null`, and `cognitoClient.js:156` (refresh path) to resolve `newSession.getIdToken().getJwtToken()`.

**Estimate:** 30 minutes + an end-to-end smoke test.

---

### **C-3. AU-9 "append-only enforced at DB layer" is not actually in effect — Lambdas connect as RDS master**

**Affected:** `backend-lambdas/_shared/db.py:72-100`, `backend-lambdas/_shared/migrations/001_audit_logs.sql:56-76`, `002_poam.sql:166-186`, `003_sprs.sql`.

**Description:** The migrations correctly create the `audit_app`, `poam_app`, `sprs_app` roles and `REVOKE UPDATE, DELETE, TRUNCATE` from each. The Lambdas, however, fetch credentials from the Secrets Manager secret `bis3-defense/staging/rds/master` (`infra/foundation/secrets.tf:23`) — the **master** credential — and open `psycopg2.connect(... user=creds["username"] ...)`. The DB-layer REVOKEs are therefore not in the request path. A bug in the audit-logs Lambda, a SQL injection anywhere in the stack, or a compromised Lambda could run `DELETE FROM audit_log` or `TRUNCATE poam` and the DB would allow it.

**Impact:** Direct contradiction of the docstring compliance claims (`AU-9 Protection of Audit Information — no UPDATE/DELETE grants to app role`). In a FedRAMP High SAR this is a reportable deviation between the SSP and the implementation. Non-repudiation (AU-10) is weakened too, because an attacker who reaches the DB via the Lambda path can erase or alter actor_id history.

**Remediation:**
1. Create one secret per app role: `bis3-defense/staging/rds/audit_app`, `.../poam_app`, `.../sprs_app`. Put the role's own password in each.
2. Set each Lambda's `DB_SECRET_ARN` env var to its own role's secret.
3. Update each Lambda's Secrets Manager IAM statement to its own secret ARN (least privilege).
4. Smoke-test that `DELETE FROM audit_log` fails as the audit_app user and succeeds as master (as proof the REVOKE is effective).

**Estimate:** 4 hours including rotation + smoke tests.

---

### **C-4. Audit-log SHA-256 hash chain is documented but not implemented**

**Affected:** `src/security/auditLogger.js:71-73`, `backend-lambdas/audit-logs/handler.py:131-173`, `backend-lambdas/_shared/migrations/001_audit_logs.sql:19-33`.

**Description:** `auditLogger.js:71-73` comments: *"SHA-256 chain: in production, server computes hash of (prev_hash + entry). Client writes the entry; server handles hash chaining (AU-9)."* The migration adds a `previous_hash TEXT` column. The audit-logs Lambda never reads, computes, or writes `previous_hash`. No hash chain exists. No tamper-detection.

**Impact:** AU-9(3) ("Protection of Audit Information — cryptographic protection") and the implicit AU-10 non-repudiation claim rest on a mechanism that is not there. The migration column is a Chekhov's gun that never fires. A row-level insert from any process with INSERT privilege (including the master user, see C-3) can backdate, reorder, or silently inject an entry.

**Remediation:**
1. In `backend-lambdas/audit-logs/handler.py::handle_post`, inside the INSERT path:
   - Begin a transaction (`SERIALIZABLE` isolation).
   - `SELECT id, created_at, previous_hash, ... FROM audit_log ORDER BY id DESC LIMIT 1 FOR UPDATE`.
   - Compute `sha256(prev.previous_hash || '|' || canonical_json(entry))`. For the first row, seed with a constant.
   - INSERT including the computed `previous_hash`.
   - Commit.
2. Add a `verify_chain(org_id, since_id)` admin endpoint that re-walks and validates — gates AU-9 claims at audit time.
3. Store the chain tip in a separate KMS-signed envelope periodically (e.g. hourly to `audit_log_tips` table with KMS Sign/Verify) so an attacker who compromises the DB can't silently rebuild the chain from a forged root.

**Estimate:** 6–8 hours (handler + tests + verify endpoint).

---

### **C-5. CORS `AllowOrigin: '*'` with authenticated routes — baseline not GovCloud-prod-ready**

**Affected:** `backend-lambdas/_shared/infra/api-gateway.yaml:36`, all Lambda templates' `AuditOptionsMethod` / `PoamOptionsMethod` / `SprsOptionsMethod`, and `backend-lambdas/_shared/responses.py:37`.

**Description:** The shared Gateway, every OPTIONS method, and the default response headers are `Access-Control-Allow-Origin: *`. The responses.py header set also exports `Access-Control-Allow-Headers: Content-Type,Authorization,...` and `Access-Control-Allow-Methods: GET,POST,PUT,DELETE,OPTIONS`. CORS wildcard with Bearer-token API is a 3PAO ding and in practical terms it lets any origin that can get a user's token (phishing, compromised CDN, malicious browser extension) make cross-origin API calls with the user's credentials.

**Impact:** SC-7 (boundary protection) and SC-8 are documented as hardened in docstrings but the wildcard origin undermines them. Not an immediate exploit vector, but a flag any assessor will pull out of the deployment doc and ask about on day 1.

**Remediation:**
1. Replace `AllowOrigin: '*'` with the real Vite-served frontend origin(s): `https://app.csrmfc.com` and whatever staging domain you keep, as a comma-separated list; API Gateway doesn't support multiple origins in a managed CORS block, so echo the request Origin when it's on an allowlist.
2. Mirror the change in `_shared/responses.py:_DEFAULT_SECURITY_HEADERS` so Lambda-generated error responses don't re-open the door.
3. Remove `Access-Control-Allow-Headers` wildcards; keep only `Content-Type, Authorization, X-CSRF-Token`.
4. Gate the change behind a `AllowedCorsOrigin` parameter that is already in `api-gateway.yaml` — just change the default from `*` to the staging origin and wire prod separately.

**Estimate:** 2 hours.

---

## HIGH findings — should fix pre-launch

### H-1. Node package vulnerabilities: 5 HIGH (nanoid, postcss, source-map-js, vite, browserslist) — `package.json`, `package-lock.json`

`npm audit` tonight: 1 low, 2 moderate, 5 high. The high-severity ones are the Vite build chain:
- `nanoid <3.3.18` — three high CVEs (indefinite loop, integer overflow).
- `browserslist <=4.28.6` — unbounded memory growth / prototype write.
- `postcss <=8.5.11` — arbitrary file read via sourceMappingURL (CVSS 7.5).
- `source-map-js <1.2.2` — event-loop DoS.
- `vite 5.4.2` — three CVEs including `server.fs.deny` bypass and dev-server request forgery.

**Impact:** These are build-time dependencies, so in prod they don't run. But FedRAMP High RA-5 requires monthly vulnerability scanning with remediation SLAs (30 days for high); npm audit will surface these and a CI-gating policy will fail. Also, **Vite 5.4.2** CVEs can leak secrets during dev-server runs if Fred's dev box is on a shared network.

**Remediation:** `npm install vite@^5.4.21 --save-dev` (fixes all transitive high CVEs), then `npm audit fix`. Verify dev server starts.

**Estimate:** 30 min.

---

### H-2. `python-jose==3.3.0` — EOL JWT library with unpatched algorithm-confusion CVE (CVE-2024-33663) — `backend-lambdas/*/requirements.txt`

python-jose 3.3.0 was released July 2021 and the project has been effectively abandoned since. CVE-2024-33663 (algorithm confusion when a JWKS entry uses RSA but `alg` claims HS256) does not have a fix in 3.3.0; the jose-maintained 3.4.x stream does not fully remediate either. Multiple security-focused projects have migrated off python-jose for exactly this reason.

**Impact:** You rely on python-jose for every JWT verification. Even though you enforce `algorithms=["RS256"]` (good — this is the recommended mitigation), the dependency is unmaintained and will keep accumulating audit flags. For AC-14 / SA-22 "no unsupported components" this is reportable.

**Remediation:** Migrate `_shared/jwt_verifier.py` to `authlib` (actively maintained, Anthropic-adjacent used by many AWS projects) or `PyJWT >= 2.9.0` + `cryptography`. The change is local — `jose.jwt.decode(...)` → `jwt.decode(..., algorithms=['RS256'], audience=..., issuer=...)` — but validate all claim handling (`token_use`, `client_id`) carries over.

**Estimate:** 3 hours including unit tests.

---

### H-3. `.gitignore` is missing `node_modules/` — 5,697 tracked files include an AWS crypto dependency tree that's partially broken by the Supabase removal — `.gitignore`

`git ls-files | grep -c '^node_modules/'` returns **5,697**. The root `.gitignore` covers `lambda-layers/*/python/`, `backend-lambdas/.../*/function.zip`, `**/.DS_Store`, and a long list of `*.bak` patterns, but **never adds `node_modules/`**. The Supabase extraction tonight staged ~2,000 node_modules deletions (visible in `git status`) alongside new untracked `@aws-sdk/` / `amazon-cognito-identity-js/` trees that will never make it in because they weren't `git add`ed.

**Impact:**
- Repo size is inflated and PRs are unreviewable.
- You can accidentally ship bytecode of a lib you thought you removed (a prior Supabase blob may still be in `dist/assets/index-*.js` on the CDN).
- A supply-chain compromise of a transitive dep can be masked inside the tracked copy.
- GitHub's secret scanning will report false positives on tracked minified bundles.

**Remediation:**
```
echo 'node_modules/' >> .gitignore
echo '.env' >> .gitignore
echo 'dist/' >> .gitignore
git rm -r --cached node_modules dist frontend/node_modules frontend/dist
git commit -m "chore(repo): untrack node_modules, dist, .env"
```

**Estimate:** 1 hour including a CI rebuild to make sure nothing was depending on the tracked tree.

---

### H-4. No RDS Terraform — `csrmfc-db-prod` exists only as a verbal agreement

**Affected:** no `aws_db_instance` or `aws_rds_cluster` resource exists anywhere under `infra/` (verified via `grep -r aws_db_instance infra/`). Only `infra/foundation/secrets.tf:25` references it by name in a secret description.

**Description:** The Lambda templates (`DbHost: !Ref DbHost`, `DbSecretArn: !Ref DbSecretArn`) assume a pre-existing RDS instance. There is no code enforcing:
- `storage_encrypted = true` and the CMK used (SC-28).
- `iam_database_authentication_enabled` (for a future migration off master passwords, which you want anyway — see C-3).
- `rds.force_ssl = 1` parameter group (SC-8 — currently relies on `sslmode=require` on the client, which the client can downgrade).
- Automated backups + `backup_retention_period` ≥ 35 days (CP-9).
- `multi_az = true` (CP-7).
- `deletion_protection = true` (SI-7).
- `publicly_accessible = false` and VPC security group ingress scoped to Lambda SG only (SC-7).
- `auto_minor_version_upgrade = true` and a manual maintenance window (SI-2).

**Impact:** Half of the SC-28 / CP / SC-7 SSP claims cannot be demonstrated by an IaC artifact. A 3PAO asks "show me where encryption-at-rest is enforced" and you have nothing to point at other than an AWS console screenshot.

**Remediation:** Add `infra/data/rds.tf` provisioning the DB from scratch (even as import), DB parameter group with `rds.force_ssl=1` and `log_statement=ddl`, subnet group in the private subnets, option group with `audit=1` for `pgaudit`, and KMS CMK with rotation. Set `deletion_protection=true`, `copy_tags_to_snapshot=true`, `performance_insights_enabled=true` with the CMK.

**Estimate:** 6 hours.

---

### H-5. Backup files, backups directories, and three `App.jsx.backup_*` tracked in git — repo cleanup required

`git ls-files '*.bak'` returns one tracked (`index.html.bak`), but the working tree is dense with uncommitted `.bak` / `.pre-step*.bak` / `.pre-font-fix.bak` / `.pre-theme-fix.bak` / `.pre-govcloud-migration.bak` / `App.jsx.backup_20260403_*` files (all three are tracked in git as confirmed by `git ls-files 'src/App.jsx.backup_*'`). There's also a full `~/mnt/csrmfc-ai/.theme-fix-backup-20261212-213147/` tree sitting in the repo root.

**Impact:** A stale `Auth.jsx.pre-govcloud-migration.bak` that still imports from Supabase, or an `App.jsx.backup_20260403_214446` that no one audits, is one `git grep` away from embarrassing you in a 3PAO interview or showing off dead code paths to a prospect. CM-2 "baseline configuration" also wants a single source of truth.

**Remediation:**
```
git rm src/App.jsx.backup_*
git rm -r .theme-fix-backup-*
find . -name '*.bak' -not -path './node_modules/*' -not -path './.git/*' -delete
```
Then confirm `.gitignore` already covers the `*.bak` patterns (it does for most; add `*.backup_*` explicitly).

**Estimate:** 1 hour.

---

### H-6. Hard-coded Cognito pool/client defaults inside Python and YAML — brittle on env rename

`backend-lambdas/_shared/jwt_verifier.py:28-29` and `backend-lambdas/_shared/cognito_client.py:22-24` default `USER_POOL_ID` and `USER_POOL_CLIENT_ID` to `us-gov-west-1_0VaQnbcFH` / `anrf7jlfgfevp7c6esu705p7k`. Every Lambda template has the same defaults in its `Parameters:` block.

**Impact:** When Fred spins up a prod pool, forgetting to set one env var on one Lambda means that Lambda silently accepts tokens from the dev pool. That's a tenant-crossing bug waiting to happen. IA-5 / CM-6 flag it.

**Remediation:** Delete the defaults. Make the env var / CFN parameter required and fail-fast in `jwt_verifier.py` module init if unset:
```python
if not USER_POOL_ID or not USER_POOL_CLIENT_ID:
    raise RuntimeError("Cognito pool/client env required")
```

**Estimate:** 1 hour.

---

### H-7. `COOKIE_DOMAIN = "api.staging.app.bis3ai.com"` is hard-coded — cookie flow will break in prod and cannot be CSRF-tested today — `backend-lambdas/_shared/cookies.py:16`

Hard-coded domain. Also, since the frontend uses `credentials: 'omit'` Bearer and never accepts cookies, `cookies.py` is effectively unreachable from the SPA path — but it's still used by `extract_auth_token` for parsing. The module is in an inconsistent state: half the file (CSRF double-submit cookie, `build_session_cookies`) is dead; the other half (`parse_cookies`, `extract_auth_token`) is live.

**Remediation:** Either (a) finish migrating to the httpOnly-cookie session model (strongly recommended — matches federal best practice, kills the localStorage-stored-refresh-token problem below), or (b) delete the cookie-building functions entirely so there's no half-built API surface. If (a), make the domain an env var.

**Estimate:** (a) 8 hours, (b) 1 hour.

---

### H-8. Refresh tokens stored in `localStorage` by `amazon-cognito-identity-js` — 30-day XSS-reachable credential — `src/auth/cognitoClient.js` + lib default

`amazon-cognito-identity-js@6.x` stores the id / access / refresh tokens under `CognitoIdentityServiceProvider.<clientId>.<username>.*` in `localStorage`. The refresh token has a 30-day max-age per `cookies.py:28`. Any XSS on the SPA grants the attacker a 30-day session.

Also, several other components write app state to `localStorage` under keys like `rr_audit_log`, `rr_poam_v1`, `rr_sprs_*`, `rr_atm_*`, `rr_lck_*`. The rate-limiter / lockout store is **in `localStorage`**, meaning a user can clear it and bypass lockout. That's AC-7 ("Unsuccessful Logon Attempts") on paper only.

**Remediation:**
1. Migrate to the httpOnly-cookie model that `cookies.py` already scaffolds — Lambda sets Set-Cookie, SPA uses `credentials: 'include'`, no JS-readable tokens at all.
2. Move login-attempt tracking off `localStorage` into Cognito (`IA-2(1)`, `AdminSetUserPassword` lockout counter on the pool side) or into a DynamoDB table keyed by hashed email.
3. Add a strict CSP (Content-Security-Policy) — the backend `responses.py` sends `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` for API responses (good), but no CSP is set on the SPA's own index.html. Add via CloudFront response-headers policy.

**Estimate:** 6 hours for (1) and (2); 1 hour for CSP.

---

### H-9. `rr_lck_*` lockout is bypassable; demo-path lockout is in the browser, not the server — `src/components/Auth.jsx:118-146`

Separate call-out of the AC-7 problem above. In demo mode, after three failed attempts, `localStorage.setItem(lk, Date.now())` sets a lock. `localStorage.clear()` from DevTools removes it. In live mode, the Cognito-rejected branch *also* increments the local counter rather than relying on Cognito's own `TooManyFailedAttemptsException`, so a sophisticated attacker can bypass client-side lockout and hit Cognito as much as it lets them. Low practical risk (Cognito will shut them down eventually), but the compliance claim ("AC-7 implemented") is defensible only on the server side.

**Remediation:** Ignore client-side counters in live mode; map Cognito's `TooManyFailedAttemptsException` to the lockout screen directly.

**Estimate:** 1 hour.

---

### H-10. OIDC role trust and workflow permissions permissive but survivable; `v1.10-*` branch pattern is risky — `.github/workflows/deploy-backend.yml`, `.github/workflows/deploy-frontend.yml`

- `permissions: id-token: write, contents: read` is the right OIDC minimum.
- `on: push: branches: [main, 'v1.10-*']` means every branch matching `v1.10-*` auto-deploys to `us-gov-west-1` using the deploy role. Tonight's active branch (`fix/nessus-importer-compliance`) doesn't match so it's safe, but the pattern is wide enough that `v1.10-x` from a feature branch could ship straight to the AWS account.
- Deploy role ARN `arn:aws-us-gov:iam::615978631048:role/github-actions-backend-deploy` is public (fine — role ARN is not sensitive), but the trust policy was not reviewed as part of this audit — verify it's restricted to `repo:ballard-is3/csrmfc-ai:ref:refs/heads/main` (and not just `repo:*:*`).
- No branch protection, no required PR review, no required status checks, no CODEOWNERS enforcement (not in the repo; may be set in GitHub UI — verify).
- Workflow runs `aws lambda update-function-code` directly, bypassing CloudFormation drift tracking for the Lambda code. Fine for speed, but means a `sam deploy` later may overwrite with a stale zip.

**Remediation:**
1. Narrow the trigger to `branches: [main]` + a `tags: ['v*']` filter.
2. Require 1 approving review + passing CI on main via GitHub branch protection.
3. Audit the OIDC trust policy JSON for exact `sub` match on branch.
4. Add CODEOWNERS for `backend-lambdas/` and `infra/` → `@fredrick`.

**Estimate:** 1 hour (the GitHub side) + policy review.

---

## MEDIUM findings — fix in the first 90 days

### M-1. User-controlled fields in audit-logs POST not length-capped: `session_id`, `nonce`, `ip_address`, `user_agent` — `backend-lambdas/audit-logs/handler.py:143-149`

`action` and `target_type` are capped; `session_id`, `nonce`, `user_agent`, `ip_address` are not. A malicious or buggy client can send a 1 MB `user_agent` string that goes straight to `audit_log.user_agent TEXT`. Not a security hole, but an audit-log amplification DoS primitive.

**Remediation:** Add `MAX_SESSION_ID_LEN = 128`, `MAX_NONCE_LEN = 128`, `MAX_USER_AGENT_LEN = 512` and clamp before INSERT.

**Estimate:** 30 min.

---

### M-2. `next_poam_number` is a `SECURITY INVOKER` plpgsql function doing read-modify-write without `SERIALIZABLE` or explicit lock — `002_poam.sql:93-119`

`INSERT ... ON CONFLICT DO UPDATE ... RETURNING last_value` is race-safe inside Postgres (the conflict path takes a row lock), so this actually works. But the function doesn't declare `SECURITY DEFINER` either, which means every Lambda role (future audit_app, sprs_app, etc) would need `EXECUTE` on it. Not a bug today but a maintenance landmine.

**Remediation:** Declare `SECURITY DEFINER` and `SET search_path = public, pg_temp`, owner = a dedicated `poam_owner` role. Add a unit test that inserts 100 POAMs in parallel and asserts no duplicates.

**Estimate:** 2 hours.

---

### M-3. POAM `_sanitize_text` HTML-escapes server-side — not harmful but not useful either — `backend-lambdas/poam/handler.py:93-103`

Replacing `<`/`>`/`"` at write time blocks future API consumers from storing legitimate text that contains those characters (STIG descriptions, OpenSCAP output). The right place to escape HTML is at the point of rendering (the React SPA, which already escapes by default). Storing `&lt;` in the DB corrupts data for CSV exports to eMASS and for any other integration.

**Remediation:** Remove server-side HTML escaping. Keep the length clamp and the `.strip()`. Let the SPA handle output encoding (React does it automatically for `{text}` interpolation).

**Estimate:** 30 min + a regression test on eMASS CSV export.

---

### M-4. Lambda `Policies` block `Resource: "*"` on `logs:CreateLogStream` and `logs:PutLogEvents` — scope to the Lambda's own log group

Every Lambda template grants `logs:CreateLogStream` / `logs:PutLogEvents` on `*`. SAM auto-creates the log group `/aws/lambda/<fn-name>`. Scope the inline policy to `arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:/aws/lambda/bis3-defense-<name>:*`.

**Impact:** AC-6 least privilege ding.

**Estimate:** 30 min total across the three templates.

---

### M-5. `handle_update` in POAM silently drops explicit `null` for required-non-null columns — `backend-lambdas/poam/handler.py:299-306`

`if parsed is None and body[client_key] not in (None, ""):` returns an error when parse produces `None` from a non-null input. The inverse case — client sends explicit `null` for `weakness` (a `NOT NULL` column) — is accepted and sent to `UPDATE` as `None`, which the DB will reject with a `NotNullViolation` → generic 500. Not security critical, but surfacing a 500 for a client bug is poor API UX.

**Remediation:** Add an explicit "cannot null this field" list and 400 on attempt.

**Estimate:** 1 hour.

---

### M-6. `dist/` tracked in git with Supabase-era bundles present — `dist/assets/index-DQ9_T98v.js`, `dist/assets/index-DZo0_n7-.js`

The current `dist/` tree holds JS bundles from the pre-Supabase-extraction build. If any CloudFront invalidation misses one, the user's browser serves the old bundle with Supabase code paths.

**Remediation:** `git rm -r --cached dist`, add `dist/` to `.gitignore`, rebuild on deploy.

**Estimate:** 30 min.

---

### M-7. `extract_user_info` returns raw `cognito:groups` and `custom:role` without type validation — `backend-lambdas/_shared/jwt_verifier.py:199-208`

Every Lambda trusts `user_info["tenant_id"]` as a tenant UUID without re-validating. A pool misconfiguration or claims-injection via a vulnerable pre-token-generation Lambda trigger could inject a crafted string. Add a UUID shape check on `tenant_id` before using it in queries.

**Estimate:** 1 hour.

---

### M-8. `details` JSONB blob in audit-logs POST is user-controllable and goes in without sanitization or schema — `backend-lambdas/audit-logs/handler.py:138-145`

Size-capped at 32KB (good) but no shape validation. Expected usage will include PII fingerprints (emails, machine names). Ensure the DB column is encrypted at rest (depends on H-4), and consider denying nested objects deeper than 5 levels / arrays longer than 256 to avoid pathological query plans against the GIN index.

**Estimate:** 1 hour.

---

### M-9. `handle_get` in audit-logs returns full event list including `nonce` and `session_id` — role check not enforced — `backend-lambdas/audit-logs/handler.py:177-230`

Any authenticated tenant user can read all audit events for their tenant, including other users' actions. That's intentional for admin views but there's no role gate. An ISSO can read SA activity, a developer can read ISSM activity. Separation-of-duties (AC-5) wants role-gating.

**Remediation:** Add an `actor_role` check — only `issm` / `admin` / `auditor` roles can call `GET /audit`; everyone else gets `forbidden`.

**Estimate:** 1 hour.

---

### M-10. `src/services/emailService.js` and `src/services/rsaService.js` demo paths log full email bodies and RSA errors to `console.*`

`console.group('EMAIL (DEMO MODE)')` prints TO / SUBJECT / BODY — fine in demo, but if a demo mode flag flips wrong in prod it leaks CUI. Guard with `if (import.meta.env.DEV)` instead of a demo-mode check.

**Estimate:** 30 min.

---

## LOW / informational — future iteration

- **L-1.** `bis3-defense-audit/2026-04-24/04-iam-access-keys-self.json` contains a real AWS Access Key ID for the `ballardis3-admin` IAM user. Confirmed `.gitignore` excludes `bis3-defense-audit/` and `git log` shows no history — safe in git. **But the file still sits in the working tree on Fred's Mac.** Rotate that access key out of principle (it's four years from compliance-worth retention), and move the audit dump to an encrypted vault. (Key value intentionally not reproduced here per audit hygiene.)
- **L-2.** `backend-lambdas/audit-logs/handler.py` and `poam/handler.py` and `sprs/handler.py` all duplicate `_verify_caller` and `_require_tenant`. Move both into `_shared/` so there's one copy to audit.
- **L-3.** `src/components/*` has ~30 `.pre-*-fix.bak` files on disk (confirmed by `find`). All matched by gitignore — not tracked — but they clutter the working tree.
- **L-4.** No `tests/` for the new backend Lambdas. Add pytest coverage for `jwt_verifier` (positive + negative + expired + wrong-audience + wrong-client cases) — these are the most load-bearing 80 lines of code in the stack.
- **L-5.** `backend-lambdas/_shared/db.py` doesn't close the cached connection on Lambda `SIGTERM`. Low impact, minor connection leak at scale.
- **L-6.** `handle_get` for audit-logs doesn't paginate — returns up to 500 at a time with no cursor. Add `before_id` cursor.
- **L-7.** `Timeout: 10` on the audit-logs / poam / sprs Lambdas is tight if the DB cold-connect takes > 5 s on a VPC cold start. Watch CloudWatch for `Task timed out after 10.00 seconds` after first deploy.
- **L-8.** Several `console.log` and `console.warn` statements in production frontend code (counted 26). Not sensitive but noisy; wrap in `if (import.meta.env.DEV)`.
- **L-9.** `src/components/Auth.jsx:83` encodes rate-limit keys using `btoa(email).slice(0,12)` — a prefix of base64-encoded email. Weak hashing, trivially reversible. Use `SHA-256(email + salt)` if you keep client-side storage at all.
- **L-10.** `SESSION_TIMEOUT_MS = 15 * 60 * 1000` (`Auth.jsx:8`) — 15 minutes matches AC-12 for IL5; make it an env var so an assessor can prove the control.
- **L-11.** `docs/MIGRATION.md`, `docs/hosting-policy.md`, and the various `DEPLOY.md` files are good and well-written. Keep them in sync when C-3 / H-4 are fixed.

---

## Clean bill — things that look RIGHT (Fred, don't touch these)

- **Parameterized SQL everywhere.** Every `cur.execute(sql, params)` uses `%s` placeholders. I found zero string-concatenation into SQL. `handle_update` dynamically builds `SET` fragments but column names come from a constant `PATCHABLE` dict, not user input — safe. (Backend handlers.)
- **Actor / org identity bound to verified JWT, never to request body.** `handle_post` in audit-logs explicitly ignores any body-supplied `actor_id`; `handle_create` / `handle_update` in POAM use `user_info["user_id"]` and `user_info["tenant_id"]`; `sprs/handler.py:124` explicitly notes "a system_id in the body is ignored". AU-10 is actually implemented here. (Backend handlers.)
- **Every authenticated API Gateway method has `AuthorizationType: COGNITO_USER_POOLS` + `AuthorizerId`.** I verified this for every `AWS::ApiGateway::Method` in all three Lambda templates. Only OPTIONS is `NONE`, which is correct. (CORS preflight.)
- **`sslmode="require"` on every psycopg2 connect.** SC-8 at the client. (db.py:109.)
- **FIPS endpoint URL for Secrets Manager**: `https://secretsmanager-fips.{region}.amazonaws.com`. Correct. (db.py:49.)
- **Cognito password policy.** `minimum_length=15`, uppercase/lowercase/numbers/symbols required, `password_history_size=24`, `temporary_password_validity_days=1`, `mfa_configuration="ON"`, `admin_create_user_config.allow_admin_create_user_only=true`, `account_recovery_setting = verified_email`. This is a very defensible IA-5 story. (infra/foundation/cognito.tf.)
- **Soft-delete pattern for POAMs.** `handle_delete` sets `status='deferred'` instead of DROP. Matches CA-5 intent even once C-3 is fixed. (poam/handler.py:410.)
- **Tenant isolation on every query.** Every SELECT / UPDATE / INSERT includes `org_id = %s` first and `org_id` comes from the verified JWT's `custom:tenant_id`. Confirmed for `/audit`, `/poam`, `/sprs`.
- **Payload size limits.** `MAX_DETAILS_BYTES = 32KB`, `MAX_STATUSES_BYTES = 128KB`, `MAX_TEXT_LEN = 2000`. Resource-exhaustion defense done right.
- **Security headers from responses.py.** HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Cache-Control: no-store, CSP `default-src 'none'`. Minus the CORS wildcard this header set is excellent.
- **GuardDuty, Config, WAF managed rules, Flow Logs scaffolded in `infra/polish/` and `infra/backend/waf.tf`.** Rate-limit at 200 req/5min is tight enough to deter credential stuffing. SI-4 / RA-5 / SI-3 / SC-7 scaffolding is already written — mostly needs `terraform apply`.
- **`REVOKE DELETE, TRUNCATE ON audit_log FROM PUBLIC`** in migration 001. The intent is clearly right; only the Lambda connection role (C-3) doesn't yet use it.
- **The `backend-lambdas/_shared/migrations/*.sql` files are well-commented, idempotent (`CREATE TABLE IF NOT EXISTS`, `DO $$`), and explicit about compliance control mapping.** A 3PAO reads these and smiles.
- **Audit log GIN index on `details`** (`idx_audit_log_details_gin`) and partial indexes on `(org_id, cve) WHERE cve IS NOT NULL` — strong query-shape awareness. Index selection is good.
- **GitHub Actions workflow uses OIDC, not durable AWS credentials.** No long-lived access keys on runners. CA-7 implemented.
- **`docs/hosting-policy.md`** is a professional, sales-ready document. Keep it.
- **JWT `exp`, `iss`, `token_use`, and `client_id` all verified.** Algorithm pinned to RS256 (defeats "none" + algorithm-confusion attacks at the app layer).
- **JWKS cache with kid-based auto-refresh on miss.** Handles Cognito key rotation without manual intervention.

---

## Federal compliance gap table

| Control | Claimed | Actually implemented | Gap | Fix effort |
|---|---|---|---|---|
| **AU-2** Audit Events | "every state-changing action logged via auditLogger" | PARTIAL — client calls auditLog; backend `/audit` endpoint exists | Some paths (`saveSprsAssessment`, non-fatal fallbacks) silently succeed to localStorage without emitting an audit event on API failure | 2 h |
| **AU-3** Content of Audit Records | timestamp/actor/action/target/details/IP/UA in table | YES at schema level; backend captures all | None material | — |
| **AU-9** Protection of Audit Information | "append-only enforced at DB layer + SHA-256 hash chain" | NO — Lambda uses master role (C-3); hash chain not implemented (C-4) | **CRITICAL** | 10–12 h |
| **AU-10** Non-repudiation | actor_id bound to JWT sub | YES, actor fields come from JWT in every handler | Weakened by AU-9 gap | fixed by C-3/C-4 |
| **AU-11** Audit Record Retention | "archive to S3 Glacier via scheduled job (TODO)" | NO — only noted as TODO in SQL comment | Add CP-9 + AU-11 archival Lambda | 6 h |
| **AC-3** Access Enforcement | JWT required + tenant isolation | YES, enforced on every Lambda path | None material | — |
| **AC-5** Separation of Duties | not claimed explicitly | NO — ISSO/admin/auditor roles not role-gated on `GET /audit` | Add role gate (M-9) | 1 h |
| **AC-6** Least Privilege (IAM) | Policies scoped to specific resources | PARTIAL — `logs:*` on `*`; Lambda uses DB master | Scope log policy (M-4); split DB roles (C-3) | 4 h |
| **AC-7** Unsuccessful Logon Attempts | 3-strike client-side lockout | PARTIAL — client-side only, bypassable | Use Cognito-side counter (H-9) | 1 h |
| **AC-12** Session Termination | 15-min idle timeout + explicit logout | YES in `Auth.jsx`; Cognito refresh token 30 d | OK for IL5 | — |
| **IA-2** Identification and Auth | Cognito + MFA | PARTIAL — Cognito pool requires MFA, but SPA demo path accepts `000000` (C-1) and Cognito MFA challenge is not handled in live-mode path (rejects with `new Error('MFA_REQUIRED')`) | fix C-1; wire `mfaRequired` callback | 3 h |
| **IA-2(1)** MFA for privileged | "enforced in Cognito user pool config" | YES per `cognito.tf`; but IA-2 gap above undermines the proof | fixed with IA-2 | — |
| **IA-5** Authenticator Management | password policy + rotation | YES in Cognito; demo creds in client (C-1) violate | fix C-1 | — |
| **SC-8** Transmission Confidentiality | TLS enforced | YES — `sslmode=require`, HSTS, FIPS endpoints; **BUT** no `rds.force_ssl=1` parameter group (H-4) | add RDS IaC | 6 h |
| **SC-12** Key Management | KMS CMK + rotation | PARTIAL — CMK scaffolded in `infra/foundation/kms.tf`; RDS not using CMK (H-4) | — | 2 h |
| **SC-13** FIPS Crypto | AWS-LC cert #4631, FIPS endpoints | YES at Lambda; **python-jose** has no FIPS attestation but uses `cryptography` (OpenSSL FIPS) at runtime — argue in SSP | H-2 remediation also strengthens the story | 3 h |
| **SC-23** Session Authenticity | signed JWTs + SameSite=Strict | YES on JWT signing; cookie SameSite=Strict only matters if cookies get used (currently Bearer-only, H-7) | — | — |
| **SC-28** Protection at Rest | RDS encryption, S3 encryption | PARTIAL — claimed but no IaC enforces it for RDS (H-4) | H-4 fix | 6 h |
| **SI-2** Flaw Remediation | npm audit + patch cadence | PARTIAL — 8 known vulns unpatched (H-1), python-jose EOL (H-2) | patch the deps | 3 h |
| **SI-4** Information System Monitoring | GuardDuty + Config + Flow Logs + WAF | IaC scaffolded in `infra/polish/`, not applied (status unknown from code); add verification step | run terraform apply + verify | 2 h |
| **SI-10** Input Validation | type/length/enum checks | YES in new Lambdas; minor gaps per M-1 and M-8 | small cleanup | 1 h |
| **CM-6** Configuration Settings | STIG mapping via stig_id | YES at schema; no automated STIG scan | add scan pipeline later | later |
| **CM-8** Component Inventory | Config rules | YES scaffolded; apply | 2 h |
| **CP-9** Backup | automated RDS backups | NO IaC today (H-4) | fix with H-4 | — |
| **CA-5** POA&M | poam table + lifecycle | YES, high quality | — | — |
| **IR-4** Incident Handling | GuardDuty + SNS | scaffolded; no runbook | add runbook | 2 h |
| **PM-11** Mission/Business Process | system_id in SPRS | YES | — | — |

---

## Infrastructure gaps checklist (prioritized)

1. **RDS Terraform doesn't exist** (H-4). Highest priority — half the SC-/CP- story depends on it.
2. **Lambda identity** currently RDS master; split into three role-scoped secrets (C-3).
3. **WAF not attached to the shared API Gateway.** `infra/backend/waf.tf` builds an ACL but the new `_shared/infra/api-gateway.yaml` has no `web_acl_association`. Attach it.
4. **GuardDuty + AWS Config + Flow Logs** scaffolded in `infra/polish/` but no state-file artifact proving they're applied. `terraform apply` and attach state to the SSP evidence folder.
5. **KMS CMK rotation.** `infra/foundation/kms.tf` exists; verify `enable_key_rotation = true` for all CMKs; verify `grants` are scoped.
6. **CloudTrail organization-wide trail** not in any file I found. Add `aws_cloudtrail` with KMS-encrypted S3 destination and 1-year retention.
7. **Lambda reserved concurrency** not set. A single POAM endpoint under DoS will consume your whole account concurrency budget. Set `ReservedConcurrentExecutions: 100` on each (or lower).
8. **API Gateway throttling** default. Set stage-level `throttling_burst_limit` and `throttling_rate_limit`.
9. **API Gateway request validators** absent. Add inline schema per route.
10. **CloudFront in front of the API?** If you want geo-blocking (Russia, China, North Korea, Iran) per FedRAMP RA-5, you need WAFv2 attached to CloudFront or API GW with the `aws:GeoCondition` block.
11. **S3 bucket policies** — not reviewed (not in scope for this audit but should be checked).

---

## Code hygiene

- **5,697 tracked `node_modules/` files** — untrack. (H-3.)
- **3 `src/App.jsx.backup_*` tracked** — remove. (H-5.)
- **1 tracked `index.html.bak`** — remove.
- **`.theme-fix-backup-20261212-213147/` directory** in repo root — remove.
- **~30 `.bak` / `.pre-*-fix.bak` files** in working tree but gitignored — purge for tidiness.
- **`dist/` tracked in git** with pre-migration bundles — untrack (M-6).
- **`frontend/` directory** holds a half-finished Vite 8 + React 19 + TypeScript scaffold from April 2026. Decide: keep and finish, or delete. Shipping two SPA builds is a CM-2 baseline problem.
- **26 `console.*` calls** in `src/` — guard with `import.meta.env.DEV`.
- **Three nearly-identical `_verify_caller` + `_require_tenant` copies** across Lambdas — move to `_shared/` (L-2).
- **TODO / FIXME comments**:
  - `Auth.jsx:124` — "Session restore + Cognito-side MFA are TODOs for later migration steps"
  - `Auth.jsx:135` — "TODO: GET /api/me/org"
  - `001_audit_logs.sql:14` — "archive to S3 Glacier via scheduled job (TODO)"
- **Nested clone** `~/Documents/csrmfc-ai/csrmfc-ai/` — not found on disk tonight; if it exists on another machine, delete.

---

## Recommended fix order — tomorrow and next week

### Day 1 (tomorrow) — ~6–8 hours — unblocks "can I show this live?"

1. **C-2** (30 min) — change `cognitoClient.wireApiClient` to return `idToken`, redeploy; test POST /audit, /poam, PUT /sprs. This single change makes the entire live-mode flow actually work.
2. **C-1** (3 h) — gate demo UI + demo MFA on `!BACKEND_CONFIGURED`; rebuild bundle; verify demo creds no longer in prod `dist/`. Rotate `DemoAdmin2026`.
3. **H-3 + H-5 + M-6** (1 h total) — untrack node_modules, dist, `App.jsx.backup_*`; purge `.bak` files. Rebuild + redeploy.
4. **H-6** (1 h) — remove the Cognito pool defaults in Python modules and templates; redeploy.
5. **H-1** (30 min) — `npm install vite@^5.4.21 --save-dev && npm audit fix`; rebuild.
6. **M-10 + L-8** (30 min) — guard all `console.*` with `import.meta.env.DEV`.

### Day 2 — ~6–8 hours — closes the two 3PAO-killer findings

7. **C-3** (4 h) — new per-role secrets, Lambda IAM scoping, cross-cutting redeploy. **Run `DELETE FROM audit_log` as audit_app, prove it fails.**
8. **C-4** (6 h) — hash chain implementation + verify endpoint + tests.
9. **M-1** (30 min) — length caps on remaining fields.

### Day 3 — ~8 hours — RDS + CORS + OIDC hardening

10. **H-4** (6 h) — write `infra/data/rds.tf` and `terraform plan / apply` against the live DB (likely via import). Verify SC-28 / SC-8 / CP-9 claims hold against IaC.
11. **C-5** (2 h) — tighten CORS to real origins; propagate through responses.py defaults.

### Week 2 — H-2, H-8, polish

12. **H-2** (3 h) — migrate off python-jose.
13. **H-8** (6 h) — httpOnly-cookie session model, or at minimum CSP on index.html + migrate lockout off localStorage.
14. **M-4, M-5, M-7, M-8, M-9** (4 h) — small hardening and least-privilege polish.
15. Apply `infra/polish/` (GuardDuty, Config, WAF logging) if not already applied.
16. Add CODEOWNERS, branch protection, PR review requirement (H-10).

### Week 3 — tests and audit prep

17. Add pytest coverage for `_shared/jwt_verifier.py` + each handler.
18. Draft the AU-9 hash-chain verification procedure for the SSP.
19. Export `terraform state` into SSP-evidence folder.

---

## Appendix — files inspected

- `backend-lambdas/_shared/jwt_verifier.py`, `cookies.py`, `responses.py`, `db.py`, `cognito_client.py`
- `backend-lambdas/audit-logs/{handler.py, template.yaml, requirements.txt}`
- `backend-lambdas/poam/{handler.py, template.yaml, requirements.txt}`
- `backend-lambdas/sprs/{handler.py, template.yaml, requirements.txt}`
- `backend-lambdas/_shared/infra/api-gateway.yaml`
- `backend-lambdas/_shared/migrations/{001_audit_logs.sql, 002_poam.sql, 003_sprs.sql}`
- `src/auth/cognitoClient.js`, `src/api/apiClient.js`, `src/security/auditLogger.js`, `src/services/{poamService.js, sprsService.js}`, `src/components/Auth.jsx`
- `.github/workflows/{deploy-backend.yml, deploy-frontend.yml}`
- `infra/foundation/{cognito.tf, secrets.tf}`, `infra/backend/{waf.tf, apigateway.tf}`, `infra/polish/{guardduty.tf, config.tf}`
- `package.json`, `package-lock.json` (via `npm audit --json`)
- `.gitignore`, `.env.example`, `docs/hosting-policy.md`

Not inspected in depth (flagged for later pass):
- The 17 existing auth Lambdas (`auth-login`, `auth-mfa`, `auth-passkey-*`, etc.).
- `src/components/*` beyond `Auth.jsx` and the POAM/SPRS/NessusImporter touch points.
- The `frontend/` TypeScript scaffold (parallel to `src/`).
- `lambda-layers/webauthn/` and `lambda-layers/shared/`.
