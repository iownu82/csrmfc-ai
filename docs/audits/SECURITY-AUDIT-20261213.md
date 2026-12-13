# CSRMFC AI — Fresh Security & Health Audit — 2026-12-13

**Audit base state:** tag `v2.1.0-security-audit-complete` (commit `c9543b7`)
**Branch:** `fix/nessus-importer-compliance`
**Prior audit:** `docs/audits/SECURITY-AUDIT-20261212.md` (5 CRIT + 10 HIGH closed overnight; 10 MED + 11 LOW carried)
**Reader:** Fredrick Ballard (CTO, BIS3 LLC)
**Method:** Read-only recon; no files modified; no AWS write operations; two-hour timebox

---

## Executive summary

- **NEW findings this pass:** **1 CRITICAL** · **5 HIGH** · **6 MEDIUM** · **5 LOW**
- **Prior-audit findings re-verified CLOSED:** all 5 CRITs (C-1 through C-5) and all 10 HIGHs (H-1 through H-10)
- **Prior-audit findings still open:** 9 of 10 MED (M-1, M-2, M-3, M-4, M-5, M-7, M-8, M-9, M-10) + 11 LOW
- **npm audit:** **0 vulnerabilities** across `info`/`low`/`moderate`/`high`/`critical` (verified; `vite 8.4.2`, `react 18.3.1`)
- **Python deps:** `authlib==1.3.2` is **~7 minor versions behind** (current 1.9.11), `psycopg2-binary==2.9.9` vs 2.9.13, `webauthn==2.5.0` vs 3.0.1. No known-exploitable CVEs in pinned versions, but H-2 posture would benefit from a controlled bump (see N-H-2).
- **Biggest new concern:** `backend-lambdas/audit-logs/handler.py:308` has a `TypeError` crash (`len(rows, event=event)`) that makes **every `GET /audit` request return 500**. AU-6 and AU-7 (audit review) are effectively offline. This single typo breaks the entire operator-facing audit UI and will be caught by the 3PAO in the first functional test.
- **Second biggest:** two passkey Lambdas (`auth-passkey-auth-verify`, `auth-passkey-auth-options`) still carry **hardcoded Cognito pool ID + client ID defaults** — undoing H-6's fail-fast posture for those handlers specifically. Five passkey/MFA Lambdas also default `WEBAUTHN_RP_ID` to an obsolete domain (`staging.app.bis3ai.com`). Passkey origin validation becomes brittle.
- **Deploy-day blockers:** (1) the C-1 fix is TRUE for `src/` but **CI only deploys `frontend/`** — a half-finished parallel scaffold. Deploy-day will ship the wrong SPA unless the workflow is pointed at `src/` or `src/` is manually released. (2) Shared Lambda layer's Terraform `archive_file` packs **everything under `lambda-layers/shared/`** including stale local pip output — if someone runs `terraform apply` without first running `./build.sh`, python-jose 3.3.0 ships into prod inside the layer. (3) The `audit-logs` GET bug above must be patched before any AU-6 demo.
- **Supply chain:** clean on JS. Python pins are conservative but fine.
- **Dead code/cleanup:** **5 clearly orphaned** units (api/ai.js, emailService.js, fips-scanner/, api/ dir, dual-SPA tracked in `frontend/`), plus `vercel.json` still carrying Supabase CSP after the removal.

**Verdict:** The overnight fix sprint CLOSED everything it claimed to close for the main SPA + the three core data Lambdas. The regressions I found are concentrated in **passkey auth** (which the prior audit did not deeply inspect — called out in its "Not inspected in depth" list) and in **one typo** in audit-logs' GET handler. Those are hours of work, not days.

---

## New findings

### CRITICAL — N-C-1 — `audit-logs` GET handler throws `TypeError` on every request
**File:** `backend-lambdas/audit-logs/handler.py:308`
**Control:** NIST AU-6 Audit Record Review, AU-7 Audit Reduction and Report Generation, FedRAMP High baseline
**Finding:** The success response is built as:
```python
return success({"events": rows, "count": len(rows, event=event)})
```
`len()` is a builtin that accepts exactly one positional argument and **no keyword arguments**. Every call to `GET /audit` will raise `TypeError: len() takes no keyword arguments` before the response is built. The exception falls OUTSIDE the `except DBError:` block (TypeError is not a DBError), so it propagates as an unhandled exception → Lambda runtime returns a 502 with a terse error. The `_build_response` security headers never get attached to the error path either.
**Exploit scenario:** This isn't an attacker exploit — it's a prod-down defect. A 3PAO in a functional AU-6 test, an ISSM pulling the audit review UI, or any customer flipping to live mode will see 502 Bad Gateway on every audit read. CloudWatch will show stack traces for every call, and depending on the Lambda error handling wrap, those traces may leak into API Gateway's error response.
**Fix:** Change line 308 to:
```python
return success({"events": rows, "count": len(rows)}, event=event)
```
**Effort:** 5 minutes. Add a one-line pytest to assert `handle_get` returns a dict with `count` as an int.

---

### HIGH — N-H-1 — Hardcoded Cognito pool ID + client ID defaults in two passkey handlers (H-6 regression for passkey scope)
**File:** `backend-lambdas/auth-passkey-auth-verify/handler.py:65-66`, `backend-lambdas/auth-passkey-auth-options/handler.py:54`
**Control:** NIST IA-5, CM-6, SA-3
**Finding:** The overnight H-6 fix added a `raise RuntimeError(...)` to `_shared/cognito_client.py` and `_shared/jwt_verifier.py` when `COGNITO_USER_POOL_ID`/`COGNITO_USER_POOL_CLIENT_ID` are unset. But these two passkey handlers import `os.environ.get(...)` **directly** with hardcoded fallbacks to the production values:
```python
COGNITO_USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "us-gov-west-1_0VaQnbcFH")
COGNITO_CLIENT_ID    = os.environ.get("COGNITO_USER_POOL_CLIENT_ID", "anrf7jlfgfevp7c6esu705p7k")
```
A staging/dev deployment that forgets to set these env vars will silently authenticate against the production pool. The prod pool's ID and real client ID are also now committed into the handler source.
**Exploit scenario:** A dev or test env built with incomplete env vars will cheerfully validate production user tokens, mix passkey credentials across environments, or (worse) a staging passkey registration gets written against prod users. Cross-environment auth drift is extremely hard to detect from logs.
**Fix:** Mirror the `_shared/cognito_client.py` pattern — fail-fast on module load if either env var is missing:
```python
COGNITO_USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "")
COGNITO_CLIENT_ID    = os.environ.get("COGNITO_USER_POOL_CLIENT_ID", "")
if not COGNITO_USER_POOL_ID or not COGNITO_CLIENT_ID:
    raise RuntimeError("auth-passkey-auth-verify: Cognito env vars are required.")
```
**Effort:** 30 minutes (two files + a Lambda redeploy test).

---

### HIGH — N-H-2 — `WEBAUTHN_RP_ID` defaults to an obsolete domain across 5 passkey/MFA handlers
**Files:**
- `backend-lambdas/auth-passkey-auth-options/handler.py:52` + line 74 literal
- `backend-lambdas/auth-passkey-auth-verify/handler.py:59-62`
- `backend-lambdas/auth-passkey-register-options/handler.py:57` + line 81 literal `"id": "staging.app.bis3ai.com"`
- `backend-lambdas/auth-passkey-register-verify/handler.py:53-56`
- `backend-lambdas/auth-verify-challenge/handler.py:54`
- `backend-lambdas/auth-mfa/handler.py:81` (comment but illustrative)

**Control:** NIST IA-2(1), IA-2(11), SC-23, CM-6; WebAuthn L3 §5.1.3 RP identifier
**Finding:** Every WebAuthn-adjacent handler defaults `WEBAUTHN_RP_ID` and `WEBAUTHN_EXPECTED_ORIGIN` to `staging.app.bis3ai.com` and `https://staging.app.bis3ai.com` respectively. The product's current canonical domain per `vite.config.js`, `.env.example` and the audit-logs template is `app.csrmfc.com`. Two problems:
1. **Cross-domain passkey rejection.** A real passkey is bound to the RP_ID at registration time. If `WEBAUTHN_RP_ID` is unset in a staging/prod deploy, the handler will attempt to verify the assertion against the WRONG RP ID → every authentication fails with "Invalid RP ID".
2. **Information disclosure in source.** The old staging domain name is published in the source tree; whether `bis3ai.com` is still live or not, it points reviewers at an obsolete architecture.
3. **Register-options literal hardcode.** `auth-passkey-register-options/handler.py:81` prints `"rp": {"name": "BIS3 Defense", "id": "staging.app.bis3ai.com"}` as a literal string in the JSON response — this one isn't even env-driven. Any client that reads the registration challenge gets the wrong RP id outright.
**Exploit scenario:** More of a DoS + credential-portability nightmare than an exploit. Credentials registered against `staging.app.bis3ai.com` cannot be used to authenticate against `app.csrmfc.com` and vice versa. Cross-domain phishing becomes slightly easier because the wrong origin is normalized server-side.
**Fix:**
1. Delete all hardcoded `staging.app.bis3ai.com` defaults. Fail-fast on module load if `WEBAUTHN_RP_ID`/`WEBAUTHN_EXPECTED_ORIGIN` are unset.
2. In `auth-passkey-register-options/handler.py:81`, replace the literal with `RP_ID`.
3. Add both env vars to all passkey Lambdas in their `template.yaml` Environment Variables block.
**Effort:** 1.5 hours including redeploy test.

---

### HIGH — N-H-3 — 8 auth Lambdas emit ZERO audit events (AU-2 gap in passkey/MFA flows)
**Files/counts** (`grep -c "audit_log_attempt\|audit_log(" handler.py`):
- `auth-create-challenge`: 0
- `auth-define-challenge`: 0
- `auth-me`: 0
- `auth-passkey-auth-options`: 0
- `auth-passkey-auth-verify`: 0
- `auth-passkey-register-options`: 0
- `auth-passkey-register-verify`: 0
- `auth-verify-challenge`: 0

**Control:** NIST AU-2 Audit Events, AU-12 Audit Record Generation, IA-2(1) MFA audit, FedRAMP High baseline
**Finding:** Compare `auth-login:7`, `auth-mfa:9`, `auth-setup-mfa:10`, `auth-refresh:5`, `auth-reset-password:5`, `auth-verify-srp:9` — the "classic" SRP/password/MFA path has rich auditing. The passkey (WebAuthn) and Cognito-trigger paths have none. A user who enrolls a hardware passkey, authenticates by passkey, or re-registers a passkey leaves **no audit trail in the application layer** at all. (Cognito itself writes to CloudTrail, but a 3PAO wants the application-level AU-3 "actor, action, target, result" record in the SSP-defined audit table.)
**Exploit scenario:** An insider enrolls a rogue passkey through `auth-passkey-register-verify`. No audit row is written to `audit_log`. The attacker then authenticates passkey-only and the login doesn't show up in the audit review UI either. No breadcrumb except Cognito CloudTrail (which an attacker with Cognito admin couldn't suppress, but which doesn't carry application-context fields like `actor_role`/`org_id` without a correlation step).
**Fix:** Add `audit_log_attempt(status, email, metadata)` at both the entry and exit of each of the 8 handlers:
- Start: `audit_log_attempt("passkey_register_start", email, {...})`
- Success: `audit_log_attempt("passkey_register_success", email, {...})`
- Failure: `audit_log_attempt("passkey_register_failure", email, {"reason": str(e)})`
**Effort:** 3 hours across 8 handlers + test.

---

### HIGH — N-H-4 — No VPC Flow Logs exist anywhere in `infra/`
**Files:** no `aws_flow_log` resource present; verified via `grep -rn "flow_log\|FlowLog" infra/` → no results.
**Control:** NIST AU-12(1), SI-4(4), SC-7(9), AC-4(26); CMMC L2 AU.L2-3.3.1; FedRAMP High RA-5 companion
**Finding:** The VPC is scaffolded (`infra/backend/vpc.tf`), NAT + egress is set, security groups constrain to port 443, but no VPC Flow Logs are emitted. Without flow logs there is no record of packet-level egress from the Lambda ENIs, no evidence that `0.0.0.0/0:443` egress is going only to AWS service endpoints, and no way to investigate suspected exfil post-incident.
**Exploit scenario:** Not an exploit — a detection gap. A compromised Lambda exfilling CUI to an attacker-controlled HTTPS endpoint would leave no network-layer breadcrumb, because GuardDuty's "unusual destination" rule relies on flow logs.
**Fix:** Add to `infra/backend/vpc.tf` (or a new `infra/backend/flow-logs.tf`):
```hcl
resource "aws_flow_log" "vpc" {
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow.arn
  iam_role_arn         = aws_iam_role.flow_logs.arn
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  max_aggregation_interval = 60
  log_format = "$${version} $${account-id} $${interface-id} $${srcaddr} $${dstaddr} $${srcport} $${dstport} $${protocol} $${packets} $${bytes} $${start} $${end} $${action} $${log-status} $${vpc-id} $${subnet-id} $${instance-id} $${tcp-flags} $${type} $${pkt-srcaddr} $${pkt-dstaddr}"
}
```
Plus the CloudWatch log group (KMS-encrypted via platform CMK) and the IAM role.
**Effort:** 2 hours including apply + verification that flow logs are populating.

---

### HIGH — N-H-5 — Dual SPA: CI deploys `frontend/` but Fred works in `src/` (CM-3 / deploy mismatch)
**Files:** `.github/workflows/deploy-frontend.yml:21-23` (`paths: ['frontend/**']`), `frontend/package.json` (React 19 + TS + react-router), `src/*` (React 18 + Vite 8 — the one actually iterated on tonight)
**Control:** NIST CM-3 Configuration Change Control, CM-6, SA-3, CA-7
**Finding:** The GitHub Actions workflow `deploy-frontend.yml` only triggers on `frontend/**` changes and only builds `frontend/`. But every security fix landed tonight is in `src/` — Auth.jsx, cognitoClient.js, demo stubs, sessionStorageAdapter.js, vite.config.js. `src/` is deployed to **where?** — manually via `vite build && aws s3 sync`, or via Vercel (`vercel.json` exists, still carrying Supabase CSP). The CI workflow's `check_frontend` step even has a no-op path for when `frontend/` is absent — "No frontend/ directory... real React SPA comes in Stage 7".
**Exploit scenario:** Not an exploit. A deploy-day CM failure: when Fred pushes a prod release, the backend Lambda bits ship cleanly via `deploy-backend.yml`, but the SPA is either (a) silently built from the empty `frontend/` scaffold and sent to S3 (today's state — that stub replaces the real app), or (b) nothing happens because `frontend/` has no real pages yet. Either way, the fixes to `src/` only reach users if Fred remembers to deploy them by hand.
**Fix:** Pick one path:
- **Option A (recommended, fastest):** Point `deploy-frontend.yml` at the repo root (`npm ci && npm run build && aws s3 sync dist/`) and `paths: ['src/**', 'vite.config.js', 'package.json']`. Delete `frontend/` after confirming nothing in there is live.
- **Option B:** Complete the `frontend/` TS/React-19 port, cut `src/` over, and remove `src/` once at parity.
Also: delete `vercel.json` if Vercel is no longer a deploy target, or rewrite its CSP to remove `https://*.supabase.co` and `wss://*.supabase.co`.
**Effort:** 2 hours if Option A; days if Option B.

---

### MEDIUM — N-M-1 — Shared Lambda-layer Terraform packs the whole `lambda-layers/shared/` directory — stale `python/` content ships verbatim
**File:** `infra/backend/lambda-layer.tf:49-55`
**Control:** NIST CM-2, SA-15, SI-7 (software integrity), SR-3 (supply chain)
**Finding:** The shared layer uses `archive_file` with `source_dir = "${path.root}/../../lambda-layers/shared"` and excludes only `build.sh` + `.DS_Store`. The `python/` subdirectory is the output of `./build.sh` and is .gitignored, but a `terraform apply` **packages whatever is currently on disk**, including whatever stale pip install residue sits in `python/`. On the audit host tonight `lambda-layers/shared/python/` still has `jose/`, `ecdsa/`, `rsa/`, `python_jose-3.3.0.dist-info/` — all left over from the pre-H-2 build. If someone runs `cd infra/backend && terraform apply` tonight without first running `cd lambda-layers/shared && ./build.sh`, python-jose 3.3.0 ships into prod inside the shared layer, next to authlib. H-2 then is only logically fixed — the artifact can still contain the CVE-bearing library.
**Exploit scenario:** Imported modules in `_shared/jwt_verifier.py` use `authlib` only — python-jose would be dead weight in the zip. BUT a future bug that `import jose` as a typo would silently succeed. More importantly, a 3PAO SBOM review of the deployed zip would flag python-jose 3.3.0 and reopen H-2.
**Fix:** (a) Add `rm -rf python/` to `build.sh`'s very first step (already there). (b) Make the Terraform archive_file depend on a `null_resource` with a `provisioner "local-exec"` that invokes `build.sh` unconditionally. (c) Or switch to building the layer via a CI step with `pip install -t ...` into a clean tempdir. (d) Interim: delete the stale `python/` on the audit host so the next apply packs only authlib:
```
cd lambda-layers/shared && ./build.sh
```
**Effort:** 30 min for a null_resource wrapper; 2 hours for a CI-based build.

---

### MEDIUM — N-M-2 — `api/ai.js` orphaned Vercel serverless function proxies to Anthropic with `Access-Control-Allow-Origin: *` and no auth
**File:** `api/ai.js` (whole file)
**Control:** NIST AC-3, SC-7, SI-10, IA-2; AWS/Anthropic key-protection hygiene
**Finding:** `api/` contains a single Vercel-style serverless handler that proxies any POST body to `https://api.anthropic.com/v1/messages` using `process.env.ANTHROPIC_API_KEY`, no auth required, `Access-Control-Allow-Origin: *`. No `src/` or `frontend/` module imports it. It's wired to Vercel if `vercel.json` is still live. If deployed, any browser on any origin can run unlimited Claude calls on Fred's API key.
**Exploit scenario:** If `vercel.json` is live and `api/ai.js` is deployed, a drive-by script on any site can `fetch('https://app.csrmfc.com/api/ai', {method: 'POST', body: '...'})` and burn through ANTHROPIC_API_KEY credits — potentially tens of thousands of dollars per day. Even without a public deploy, committing the pattern invites a new developer to re-enable it.
**Fix:** Delete `api/ai.js` and the empty `api/` directory. Delete `vercel.json` or rewrite it to point at the GovCloud architecture. If AI features are needed in the SPA, call Bedrock-in-GovCloud via a Cognito-authed Lambda, not Vercel-fronted Anthropic.
**Effort:** 10 min.

---

### MEDIUM — N-M-3 — `vercel.json` CSP still allows `https://*.supabase.co` after Supabase extraction
**File:** `vercel.json:24` (connect-src)
**Control:** NIST SC-7 Boundary Protection, SI-10(5) Restrict Inputs to Trusted Sources, CM-6 Configuration Settings
**Finding:** The supply-chain migration off Supabase is complete in `src/` (zero `supabase` imports), but `vercel.json` still ships a CSP that allows `https://*.supabase.co` and `wss://*.supabase.co`. If Vercel is still deploying, the browser will accept Supabase-destination script and connect behavior that no component of the app should ever need. Attack surface broader than the stated boundary.
**Exploit scenario:** A supply-chain compromise or malicious script inclusion could reach `*.supabase.co` without a CSP trip. Low real-world probability but failed boundary-settings-match review.
**Fix:** Delete `vercel.json` if Vercel is no longer live; else replace the Supabase hosts with `https://cognito-idp-fips.us-gov-west-1.amazonaws.com` and the API Gateway host.
**Effort:** 10 min.

---

### MEDIUM — N-M-4 — `backend-lambdas/fips-scanner/` is an orphaned 145MB project (no route, no template, no infra ref, Python 3.14 .venv)
**File:** `backend-lambdas/fips-scanner/` entire tree
**Control:** NIST CM-8 Component Inventory, SA-3, SI-7, SR-3
**Finding:** Separate scanner project under `backend-lambdas/fips-scanner/` with its own source tree, pytest config, pyproject.toml, 145MB .venv (.venv is gitignored but still on-disk). No `template.yaml`. No reference in `infra/*.tf`. No API Gateway route. No deploy workflow. The venv targets Python 3.14, which is **not a supported Lambda runtime** (Lambda max is 3.12). Either (a) it's a never-shipped prototype, or (b) it's deployed via some out-of-band path that bypasses the CM baseline.
**Exploit scenario:** Not an immediate exploit. Dev-env drift: a 3PAO asking "what's in this directory" will get a non-answer. Dead code is harder to audit than live code. Also the 145MB venv dir on Fred's working tree slows every `git status`, `find`, and backup.
**Fix:** Decide: (a) wire it into `infra/` with a template.yaml + Lambda route + deploy workflow and align Python to 3.12, OR (b) move to a separate repo (`bis3-fips-scanner`), OR (c) delete if unused. Whichever, delete the 145MB .venv from the working tree (`rm -rf .venv`).
**Effort:** 30 min to delete; 4 hours to productionize.

---

### MEDIUM — N-M-5 — RDS secrets IAM policy uses `Resource = "*"` on `secretsmanager:GetSecretValue`
**File:** `infra/backend/rds.tf:444`
**Control:** NIST AC-6 Least Privilege, AC-3 Access Enforcement
**Finding:** The RDS master-secret resource policy allows `secretsmanager:GetSecretValue` and `secretsmanager:DescribeSecret` to `lambda_auth` and `lambda_admin` roles with `Resource = "*"`. Scoping should be `arn:aws-us-gov:secretsmanager:us-gov-west-1:ACCOUNT:secret:bis3-defense/*` or, better, the specific per-role secret ARNs (`.../audit_app`, `.../poam_app`, `.../sprs_app` after the C-3 split).
**Exploit scenario:** A compromised Lambda in either role could read **any** Secrets Manager secret in the account, not just the RDS creds it needs.
**Fix:** Replace `Resource = "*"` with the explicit secret ARN list. Add a condition `StringLike` on `secretsmanager:Name`.
**Effort:** 45 min including Terraform plan/apply.

---

### MEDIUM — N-M-6 — No reserved concurrency on any Lambda; no API Gateway throttling configured
**Files:** `infra/backend/lambdas.tf`, `infra/backend/apigateway.tf`
**Control:** NIST SC-5 Denial-of-Service Protection, SC-6 Resource Availability
**Finding:** `grep -rn "reserved_concurrent_executions" infra/ backend-lambdas/` returns zero results (excluding bundled botocore test data). No `aws_api_gateway_stage.throttle_settings` either. A single flood of POST /audit or POST /poam can consume the account's full unreserved concurrency budget (1000 by default), DoS'ing every other Lambda in the account — including auth-login. WAF rate-limit (200 req/5min) is in `infra/backend/waf.tf` but it only guards the shared API Gateway path; it doesn't prevent account-wide concurrency exhaustion.
**Exploit scenario:** External adversary (or botnet) hitting /audit at 1000+ RPS consumes account concurrency, causing auth-* Lambdas to throttle. Users cannot log in to the system.
**Fix:**
- Set `aws_lambda_function.*.reserved_concurrent_executions = 100` on each data-plane Lambda (`audit-logs`, `poam`, `sprs`, `fips-scanner` if productionized).
- Set `aws_api_gateway_stage.*.throttle_settings { burst_limit = 200; rate_limit = 100 }` on the shared stage.
**Effort:** 1 hour.

---

### LOW — N-L-1 — `console.*` statements not guarded by `import.meta.env.DEV` in 22 call sites
**Files:** 22 unguarded `console.log`/`console.warn`/`console.info`/`console.error` statements across `src/` (prior audit L-8 noted this; count is similar). Confirmed via `grep -rn "console\.\(log\|debug\|warn\|info\|error\)" src/ | grep -v "import.meta.env.DEV" | wc -l` → 22.
**Control:** NIST SI-11 (error information handling), AU-9 (audit information leakage)
**Finding:** Carry-over from prior audit L-8. Still relevant.
**Fix:** `if (import.meta.env.DEV) console.log(...)` around each.
**Effort:** 30 min.

---

### LOW — N-L-2 — CUI classification banners not rendered on operator views or downloads (DoDI 5200.48)
**Files:** no `CUI`/`FOUO`/`CONFIDENTIAL` string literals in rendered JSX anywhere in `src/components/UnifiedDashboard.jsx`, `POAMTracker.jsx`, `SPRSCalculator.jsx`, `ATOGenerator.jsx`, `EvidenceTracker.jsx`. Mentions exist only in `ProductRoadmap.jsx` as roadmap items.
**Control:** DoDI 5200.48 (CUI Marking), ISOO 32 CFR Part 2002, NIST AC-16 Security and Privacy Attributes
**Finding:** The product is positioned to handle CUI but has no banner, no footer, no download-page markings, no watermark on exports. DoDI 5200.48 requires CUI to be marked at creation and preserved through transformation (export). The `ATOGenerator`, `EvidenceTracker`, and `SelfAssessment` views all produce artifacts that would carry CUI once populated with real data.
**Exploit scenario:** Not an exploit — a compliance gap. A 3PAO or NIST 800-171 assessor in the IL4-5 scope will ding CM-6 and AC-16 for missing CUI markings.
**Fix:** Add a top banner component (`<CUIBanner level={classification} />`) that reads org config, and add it to App.jsx so it appears on every authenticated view. Add CUI markings to all PDF/XLSX exports via header/footer in the PDF renderer. Add a per-tenant classification config in the POAM/SPRS org settings.
**Effort:** 4 hours for the banner + download markings pass.

---

### LOW — N-L-3 — Lambda timeouts (10s) are tight for cold VPC starts + NAT egress
**File:** `backend-lambdas/audit-logs/template.yaml`, `poam/template.yaml`, `sprs/template.yaml` — all `Timeout: 10`
**Control:** NIST SC-6, CP-10 Operational Continuity
**Finding:** Carry-over from prior audit L-7. First invocation in a VPC with NAT egress for KMS/Secrets Manager + DB cold connect regularly costs 6-9 seconds. A 10-second timeout leaves almost no margin. Warm invocations will be fine; cold starts after Lambda scale-down will intermittently 500.
**Fix:** Bump to 20 seconds (`Timeout: 20`). Keep `MemorySize: 512`. Provisioned concurrency = 1 would be better for AU-6 workloads that need consistent sub-second response.
**Effort:** 10 min.

---

### LOW — N-L-4 — `SESSION_TIMEOUT_MS` in `Auth.jsx` is still hardcoded (`15 * 60 * 1000`)
**File:** `src/components/Auth.jsx:10`
**Control:** NIST AC-11 Device Lock, AC-12 Session Termination
**Finding:** Carry-over from prior audit L-10. Making this an env var lets a 3PAO prove AC-11 is configurable per policy. Fix is cosmetic but documented-audit-material.
**Fix:** `const SESSION_TIMEOUT_MS = Number(import.meta.env.VITE_SESSION_TIMEOUT_MS) || 15 * 60 * 1000;`
**Effort:** 15 min.

---

### LOW — N-L-5 — `backups/csrmfc-ai-security-audit-complete-20261213-055924.tar.gz` lives in repo tree
**File:** `backups/` directory (72KB tarball)
**Control:** NIST CM-2 Baseline Configuration, SI-2
**Finding:** `.gitignore` entry `backups/` was added (good), but the directory is still in the working tree. Low risk — it's a snapshot of the tonight-state so arguably useful. But it does inflate backups and may contain secrets if ever expanded in search.
**Fix:** Move to `~/Documents/csrmfc-ai-backups/` outside the repo, keep it as an operator snapshot.
**Effort:** 1 min.

---

## Orphaned code / dead code / cleanup

| Path | Why | Action |
|---|---|---|
| `api/ai.js` + `api/` dir | Vercel serverless proxy to Anthropic, no auth, `CORS: *`, no caller in `src/` or `frontend/` | **Delete** — N-M-2 |
| `vercel.json` | Supabase CSP still active; unclear if Vercel still deploys anything | **Delete** if Vercel inactive; else rewrite CSP — N-M-3 |
| `frontend/` entire tree | Half-finished React 19/TS scaffold. CI deploys it. Nobody is editing it. | **Decide** cut-over Option A (point CI at `src/`, delete `frontend/`) — N-H-5 |
| `backend-lambdas/fips-scanner/` | 145MB venv in tree; no template.yaml, no route, no infra ref; Python 3.14 .venv unsupported on Lambda | **Delete venv + decide** productionize or extract — N-M-4 |
| `lambda-layers/shared/python/jose/`, `ecdsa/`, `rsa/`, `python_jose-3.3.0.dist-info/` | Pre-H-2 build residue. Will ship into layer zip if apply runs before `./build.sh` | **Delete** on disk; add null_resource wrapper — N-M-1 |
| `src/services/emailService.js` | `console.group('EMAIL (DEMO MODE)')` writes full email body to console (prior M-10); zero importers in src/ | **Delete** — carry-over + add to M-10 fix |
| `src/services/rsaService.js` | Referenced once in a comment, no import chain reaches it | **Verify + delete** |
| `bis3-defense-audit/2026-04-24/` | April 2026 audit dump; AWS access key ID still in `04-iam-access-keys-self.json`; .gitignore excludes but it's on disk | **Archive to encrypted vault, rotate key** — carry-over L-1 |
| `backups/*.tar.gz` | Dec 13 security-audit tarball in repo tree | **Move outside repo** — N-L-5 |
| `infra/*/.terraform/providers/` | Local provider caches (darwin_arm64) tracked? verified in `.gitignore`? | **Verify** — low priority |
| `.pr-body.md` | PR body text file in repo root (gitignored) | **Delete** working-tree |
| `src/components/Auth.jsx:110,125,135` | 2 TODO comments about Cognito session restore + `GET /api/me/org` | **Address or ticket** |
| `backend-lambdas/_shared/migrations/001_audit_logs.sql:14` | "archive to S3 Glacier via scheduled job (TODO)" | **AU-11 implementation ticket** — carry-over |

---

## Supply chain

**npm:** `npm audit --json` → **0 vulnerabilities** across all severities. Clean state. `vite 8.4.2`, `react 18.3.1`, `@vitejs/plugin-react 6.3.1`, `amazon-cognito-identity-js ^6.3.12`, `recharts 2.12.7`. No stale pins (all released within last 18 months).

**Python:**
| Package | Pinned | Current PyPI | Delta | Notes |
|---|---|---|---|---|
| `authlib` | 1.3.2 | 1.9.11 | ~7 minor | 1.3.2 has no public exploit CVE; 1.9.x has stability improvements. Safe to bump to 1.9.11 after testing. |
| `psycopg2-binary` | 2.9.9 | 2.9.13 | 4 patch | Patch bumps only. Safe. |
| `webauthn` | 2.5.0 | 3.0.1 | Major | 3.0.x has API-breaking changes. Test carefully. |

**Transitive concerns:** none observed on the committed layer manifests. The stale `lambda-layers/shared/python/` tree carries python-jose 3.3.0 on disk (N-M-1).

**Recommendation:** add `pip-audit` or `safety check` as a CI step; it's zero-cost given authlib and webauthn's long transitive dep chains.

---

## Compliance gap matrix

| Control family | Status | Gap | Priority |
|---|---|---|---|
| **AC** Access Control | mostly ok | AC-11 session-timeout env var (L-10/N-L-4); AC-5 separation-of-duties role gate on GET /audit (carry M-9); AC-6 wildcard IAM (N-M-5) | M |
| **AU** Audit & Accountability | **partial** | AU-6/AU-7 broken by GET /audit TypeError (N-C-1 — **block**); AU-2 gap on 8 passkey/MFA Lambdas (N-H-3); AU-12(1) no VPC Flow Logs (N-H-4) | **H** |
| **CA** Assessment & Authorization | partial | SAR not drafted; POA&M template exists but no ongoing-assessment schedule | M |
| **CM** Configuration Management | partial | CM-3 deploy-mismatch between src/ and frontend/ (N-H-5); CM-6 CUI markings missing (N-L-2); CM-8 fips-scanner orphan (N-M-4); CM-6 obsolete `staging.app.bis3ai.com` defaults (N-H-2) | H |
| **CP** Contingency Planning | partial | CP-9 backups implied by rds.tf baseline but no DR runbook; no restore test documented | M |
| **IA** Identification & Authentication | partial | IA-2 passkey handler env-var regression (N-H-1/N-H-2); IA-11 re-auth cadence undocumented | H |
| **IR** Incident Response | not implemented | GuardDuty scaffolded in `infra/polish/` but no IR plan, no runbook | M |
| **RA** Risk Assessment | partial | RA-3 risk register not maintained; RA-5 vulnerability scanning (Nessus importer exists but no regular scan schedule in docs) | M |
| **SA** System Acquisition | partial | SA-15 SBOM not auto-generated; SA-3 dead code (orphans in M-4/L-5) | M |
| **SC** System & Communications | mostly ok | SC-7 no VPC Flow Logs (N-H-4); SC-5 no reserved concurrency / API throttle (N-M-6) | H |
| **SI** System & Information Integrity | partial | SI-4 flow logs gap (N-H-4); SI-7 stale layer artifact (N-M-1); SI-11 unguarded console (N-L-1) | M |
| **SR** Supply Chain Risk | mostly ok | SR-3 fips-scanner orphan (N-M-4); python deps behind but no exploit vectors | L |

---

## Carried-over findings from prior audit (still open)

### Carried MEDIUMs
- **M-1** User-controlled audit-log fields (`session_id`, `nonce`, `ip_address`, `user_agent`) still not length-capped. Verified: `backend-lambdas/audit-logs/handler.py` lines 54-56 cap `action`/`target_type`/`details` only.
- **M-2** `next_poam_number` in `002_poam.sql` still `SECURITY INVOKER`, no `SECURITY DEFINER` / explicit lock. Verified unchanged.
- **M-3** POAM server-side HTML escaping (`_sanitize_text` in `poam/handler.py:92`) still corrupts legitimate text containing `<`/`>`/`"`. Still in effect.
- **M-4** Lambda templates still grant `logs:CreateLogStream` + `logs:PutLogEvents` with `Resource: '*'`. Verified in `audit-logs/template.yaml:127`, `poam/template.yaml:102`, `sprs/template.yaml:114`.
- **M-5** `handle_update` in POAM — explicit `null` for NOT NULL columns still produces 500. Unverified this pass (not touched tonight); carry.
- **M-7** `extract_user_info` still returns `tenant_id` without UUID-shape validation.
- **M-8** `details` JSONB blob still has no schema / nesting cap.
- **M-9** `GET /audit` still has no `actor_role` gate — any authenticated user of the tenant can read everyone's audit events. Verified via `backend-lambdas/audit-logs/handler.py:260-308`.
- **M-10** `src/services/emailService.js:183` still has unguarded `console.group('EMAIL (DEMO MODE)')`. (Also: file is orphaned — see N-M-2's cleanup table.)
- **M-6** (dist tracked) — appears fixed via `.gitignore` additions (H-3). Verified clean.

### Carried LOWs
- L-1: `bis3-defense-audit/2026-04-24/04-iam-access-keys-self.json` with real IAM access key ID still in working tree. Key rotation TODO.
- L-2: `_verify_caller` + `_require_tenant` still duplicated across `audit-logs:2`, `poam:9`, `sprs:6`. Move to `_shared/`.
- L-3: `.bak`/`.pre-*-fix.bak` files not seen in working tree tonight (good — H-5 cleanup held).
- L-4: No pytest tests exist for the production code paths (only `fips-scanner/tests/unit/test_lambda_scanner.py` which is orphaned).
- L-5: `_shared/db.py` doesn't close cached connection on SIGTERM. Unverified changed.
- L-6: `handle_get` for audit-logs still has no cursor (only `limit`, `since` filter).
- L-7: `Timeout: 10` on all three data Lambdas. See N-L-3.
- L-8: 22 unguarded `console.*` calls in `src/`. See N-L-1.
- L-9: `btoa(email).slice(0,12)` weak rate-limit key in `Auth.jsx:83`. Unverified changed.
- L-10: `SESSION_TIMEOUT_MS` hardcoded. See N-L-4.
- L-11: docs synchronization ongoing — `DEPLOY.md` files in `audit-logs/`, `poam/`, `sprs/` still hardcode the old Cognito pool ID + client ID as recipe arguments. Cosmetic; same values as live.

---

## Deploy-day prep status

- [ ] **BLOCKER** N-C-1 patch applied to `audit-logs/handler.py:308` — GET /audit returns 200
- [ ] **BLOCKER** N-H-1 fix on passkey handlers — remove hardcoded Cognito pool defaults
- [ ] **BLOCKER** N-H-5 decide `src/` vs `frontend/` CI strategy; wire the CI accordingly
- [ ] N-M-1 run `cd lambda-layers/shared && ./build.sh` before any `terraform apply` for `infra/backend`
- [ ] Secrets Manager entries created: `bis3-defense/staging/rds/audit_app`, `.../poam_app`, `.../sprs_app` with per-role passwords (prior audit C-3 flow — status: codepath in place, provisioning status not verified from source alone)
- [ ] Migrations 001-004 applied to RDS (`_shared/migrations/`)
- [ ] DNS cutover for `app.csrmfc.com` + `api.csrmfc.com`
- [ ] ACM certificate validation in `us-gov-west-1` (resources exist: `infra/backend/acm.tf`)
- [ ] `ALLOWED_ORIGINS` env var set to real prod origin on each Lambda
- [ ] `WEBAUTHN_RP_ID` + `WEBAUTHN_EXPECTED_ORIGIN` set on all passkey Lambdas (per N-H-2)
- [ ] `COOKIE_DOMAIN` set per environment on all Lambdas carrying cookies
- [ ] VPC Flow Logs applied (per N-H-4)
- [ ] Reserved concurrency + API Gateway throttles set (per N-M-6)
- [ ] Delete `api/`, `vercel.json`, `backend-lambdas/fips-scanner/.venv/`, stale `lambda-layers/shared/python/`
- [ ] Rotate the April 2026 IAM access key in `bis3-defense-audit/` (carry L-1)

---

## Recommendations — priority order

1. **Tomorrow morning, before anything else: fix N-C-1** (5 min). Then run `curl -H 'Authorization: Bearer <id-token>' https://api.csrmfc.com/audit?limit=10` and confirm 200.
2. **Fix N-H-1 passkey Cognito env defaults** (30 min). This is the highest-impact H-6 regression.
3. **Fix N-H-2 WebAuthn RP_ID defaults** (1.5 hours). Prevents passkeys silently failing across environments.
4. **Add audit logging to 8 silent auth Lambdas** (N-H-3, 3 hours). AU-2 completeness.
5. **Decide the `src/` vs `frontend/` SPA strategy (N-H-5)** before any code-freeze ahead of deploy day. If keeping `src/`, point CI at it tonight.
6. **Add VPC Flow Logs** (N-H-4, 2 hours). AU-12(1)/SI-4 gap that's painless to fix.
7. **Make the shared Lambda layer build deterministic** (N-M-1, 30 min for the null_resource wrapper). Prevents a silent python-jose re-ship.
8. **Delete `api/ai.js` + `vercel.json`** (N-M-2/N-M-3, 10 min). Removes a potentially expensive AI-key abuse vector.
9. **Scope `Resource = "*"` on secrets IAM** (N-M-5, 45 min). Least privilege polish.
10. **Reserved concurrency + API throttling** (N-M-6, 1 hour). SC-5 implementation.
11. **Address carry-over M-1, M-3, M-4, M-7, M-8, M-9, M-10** in a single hardening PR (~4 hours total). The audit-logs role gate (M-9) and tenant-ID UUID validation (M-7) are the two load-bearing ones.
12. **CUI marking banner + export markings** (N-L-2, 4 hours). Puts DoDI 5200.48 story on the record.
13. **Bump Python deps** (`authlib` 1.3.2 → 1.9.11, `psycopg2-binary` 2.9.9 → 2.9.13, hold off on `webauthn` 3.0 pending API review). ~2 hours with tests.
14. **Add pytest coverage** for `_shared/jwt_verifier.py`, `_shared/hash_chain.py`, each handler's `_verify_caller`, and all three `handle_get/post/put` paths (~6 hours). Zero tests in production code is a 3PAO ding and the audit-logs TypeError (N-C-1) would have been caught by a one-line pytest.
15. **Build a `pre-deploy-checklist.md`** in `docs/operations/` that captures the Deploy-day prep status list above plus the manual steps that aren't in IaC.

---

## Appendix — files inspected

**Full read:**
- `backend-lambdas/audit-logs/handler.py` (331 lines)
- `backend-lambdas/audit-logs/template.yaml`
- `backend-lambdas/auth-passkey-auth-verify/handler.py`
- `backend-lambdas/auth-passkey-auth-options/handler.py`
- `backend-lambdas/auth-passkey-register-options/handler.py`
- `backend-lambdas/auth-passkey-register-verify/handler.py`
- `backend-lambdas/auth-verify-challenge/handler.py`
- `backend-lambdas/_shared/jwt_verifier.py`
- `backend-lambdas/_shared/cognito_client.py`
- `backend-lambdas/_shared/db.py`
- `backend-lambdas/_shared/hash_chain.py`
- `backend-lambdas/_shared/csrf.py`
- `backend-lambdas/_shared/responses.py`
- `backend-lambdas/_shared/cookies.py`
- `backend-lambdas/_shared/migrations/004_audit_log_hash_chain.sql`
- `infra/backend/rds.tf`, `rds-log-archive.tf`, `lambda-layer.tf`, `vpc.tf`, `nat.tf`, `apigateway.tf`
- `infra/foundation/cognito.tf`, `kms.tf`, `iam-lambda.tf`, `secrets.tf`
- `infra/polish/config.tf`, `guardduty.tf`
- `src/auth/cognitoClient.js`
- `src/components/Auth.jsx` (demo gating)
- `src/demo/users.js`, `src/demo/users.stub.js`
- `vite.config.js`
- `.gitignore`, `.env.example`
- `.github/workflows/deploy-backend.yml`, `deploy-frontend.yml`
- `api/ai.js`, `vercel.json`
- `backend-lambdas/fips-scanner/pyproject.toml`
- `package.json`, `package-lock.json` (via npm audit)
- `docs/audits/SECURITY-AUDIT-20261212.md` (full)

**Grepped / sampled:**
- All 16 `auth-*/handler.py` for audit event emission counts
- All 3 data-Lambda `template.yaml` for IAM/logs scoping
- `src/` tree for console/supabase/vercel/orphan imports
- `infra/` tree for IAM wildcards, flow logs, CloudTrail, throttling, reserved concurrency
- `backend-lambdas/_shared/migrations/` for 001-004 presence
- `frontend/` package.json + src tree

**Not inspected (deferred):**
- CloudFormation stacks' actual deployed state (would require `aws cloudformation describe-stacks` — out of scope for read-only audit)
- Cognito pool policy details beyond `cognito.tf` (would require `aws cognito-idp describe-user-pool`)
- Actual RDS parameter group `rds.force_ssl` live value (template is right; live state not checked)
- WAF managed rule configurations beyond scaffolding
- `src/components/*.jsx` business-logic internals beyond Auth.jsx

---

*End of report.*
