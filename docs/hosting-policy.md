# CSRMFC AI — Hosting & Infrastructure Scope Policy

## Policy

**All production and non-production infrastructure for CSRMFC AI runs
inside AWS GovCloud (us-gov-west-1) or on in-scope FedRAMP High authorized
services.** No commercial AWS, no CloudFront commercial, no Vercel, no
Netlify, no Cloudflare, no third-party edge CDNs, no commercial PaaS.

This applies to:
- The React frontend bundle (GovCloud S3, fronted by GovCloud API Gateway;
  CloudFront is not available in GovCloud)
- API Gateway, Lambda, RDS (already GovCloud via the `backend-lambdas/` SAM stacks)
- Secrets Manager, KMS, Cognito (all GovCloud)
- CI/CD runners (GitHub Actions is in the "assess before use" category —
  OIDC-federated role assumption is acceptable as the runner itself has
  no durable credentials and the deploy target is GovCloud)
- Preview / staging environments (no commercial preview hosts — if a preview
  is needed, it goes in a dev-scope GovCloud environment behind Cognito)

## Rationale

- **DFARS 252.204-7012 (a) + (b)** — covered defense information must reside
  on systems that meet the DoD CC SRG IL5 equivalent. Commercial Vercel /
  CloudFront do not meet this bar.
- **FedRAMP High** (the authorization level CSRMFC AI customers will
  require) — only services on the [FedRAMP Marketplace Authorized list]
  (https://marketplace.fedramp.gov/) may touch customer workloads. Vercel
  is not FedRAMP authorized at any level as of this writing.
- **CMMC Level 3** — same standard.
- **Zero-cost compliance posture** — even "preview" deployments outside the
  authorization boundary become a finding in a Third-Party Assessment
  Organization (3PAO) audit.

## Allowed hosting surfaces

| Surface                       | Target                                           | Notes                                                 |
|-------------------------------|--------------------------------------------------|-------------------------------------------------------|
| React production bundle       | GovCloud S3 + GovCloud API Gateway entry          | `infra/frontend/` (entry currently a Lambda stub)     |
| API Gateway                   | GovCloud API Gateway (REGIONAL)                   | `backend-lambdas/_shared/infra/api-gateway.yaml`      |
| Lambda compute                | GovCloud Lambda (arm64, python3.12)               | `backend-lambdas/<name>/template.yaml`                |
| Database                      | GovCloud RDS Postgres                             | TLS required, Secrets Manager for creds               |
| Auth                          | GovCloud Cognito User Pool                        | `us-gov-west-1_0VaQnbcFH`                             |
| Secrets                       | GovCloud Secrets Manager (FIPS endpoint)          | Rotation enabled                                      |
| CI/CD runners                 | GitHub Actions (OIDC-federated)                   | No durable AWS creds on runner                        |

## Disallowed

| Service                       | Reason                                               |
|-------------------------------|------------------------------------------------------|
| Vercel                        | Not FedRAMP authorized                               |
| Netlify                       | Not FedRAMP authorized                               |
| Cloudflare (edge/Workers/R2)  | Not FedRAMP authorized at required level             |
| Commercial AWS (any region)   | Not inside CSRMFC AI's authorization boundary        |
| Commercial CloudFront         | Same as above                                        |
| Heroku / Render / Fly.io      | Not FedRAMP authorized                               |
| Firebase / Supabase           | Not FedRAMP authorized; migration completed 2026-12-12 |

## Incident log

### 2026-12-12 — Vercel preview deployment on PR #1

**Finding:** A legacy Vercel integration on the `iownu82/csrmfc-ai` GitHub
repository (configured during the prototyping phase prior to GovCloud scope
being finalized) auto-deployed PR #1 (`fix/nessus-importer-compliance` → `main`)
to a Vercel preview URL (`csrmfc-ai-git-fix-nessus-import-a3d004-ballardft-9002s-projects.vercel.app`)
at approximately 2026-12-13T02:15Z.

**Scope of exposure:** The deployed bundle was the frontend in demo mode
only. No `VITE_API_URL`, `VITE_COGNITO_POOL_ID`, `VITE_COGNITO_CLIENT_ID`, or
other backend configuration environment variables were present in the build.
No real user data, Cognito tokens, RDS connection strings, or Secrets Manager
references were in the published bundle. Source code logic was exposed
(the JavaScript bundle is readable to anyone with the preview URL), which is
the same code that will eventually be served from GovCloud S3 after proper
authorization-boundary enforcement.

**Remediation:**
1. Vercel Git integration disconnected from `iownu82/csrmfc-ai` on 2026-12-12.
2. Vercel project `csrmfc-ai` under `ballardft-9002s-projects` deleted entirely
   on 2026-12-12. All historical preview URLs now return 404.
3. This policy document committed to the repository on 2026-12-12 to prevent
   recurrence.

**Follow-up:** Verify no credentials or secrets were included in the Vercel
preview bundle by auditing git history for the period between repo creation
and 2026-12-12 for any `.env`, `VITE_*` secrets, or Cognito/AWS credentials.
If any are found, treat as potentially disclosed and rotate.

## Enforcement

- Every PR merge should be reviewed to ensure no commercial-hosting CI
  workflow (`vercel.json`, `netlify.toml`, `.vercel/`, `_redirects` with
  non-GovCloud origins, etc.) is reintroduced.
- `grep -riE 'vercel|netlify|cloudflare|fly\.io|heroku' --include='*.{json,yml,yaml,toml,md,env*}'`
  in the repo root should return only this policy doc and historical references.
- Future hosting decisions must cite a specific FedRAMP authorization status
  in the PR description before merging.

## Demo mode / sales-demo builds

The CSRMFC AI frontend has an opt-in demo build mode (`VITE_DEMO_MODE=1`) used
for prospect walk-through URLs and local developer workflows. Production builds
MUST NOT enable it.

**Guarantees enforced at build time** by `vite.config.js`:
- Default build (`VITE_DEMO_MODE` unset or anything other than `"1"`) aliases
  `src/demo/users.js` and `src/demo/DemoButtons.jsx` to inert stubs.
- No demo credentials, demo MFA code, or Quick Demo Login UI reaches `dist/`.
- Resolved at build time by Vite's `resolve.alias` — not reliant on runtime gates.

**Guarantees enforced at runtime** by `src/env.js`:
- `DEMO_MODE_ENABLED` is dual-gated: requires BOTH `VITE_DEMO_MODE === '1'` AND
  the GovCloud backend env vars (`VITE_COGNITO_POOL_ID`, `VITE_COGNITO_CLIENT_ID`,
  `VITE_API_URL`) to be absent.
- A production build with backend configured can never enable demo paths, even
  if `VITE_DEMO_MODE` is accidentally set.

**Call sites gated by `DEMO_MODE_ENABLED`:**
- `src/components/Auth.jsx` — demo email/password login + demo MFA `000000`
- `src/components/AdminConsole.jsx` — account-unlock PIN `000000`
- `src/components/SetupPage.jsx` + `src/components/ISSOInviteAcceptance.jsx` — demo-code display text

**Enforcement:**
- CI build pipeline for the production bundle must run `npm run build` with
  `VITE_DEMO_MODE` unset.
- Sales-demo builds run with `VITE_DEMO_MODE=1 npm run build` and deploy to
  a separate GovCloud S3 bucket and entry point clearly labeled "demo" in
  its URL. Demo builds must not be served from the production bucket or
  entry point.
- A build-step check: `! grep -r 'DemoAdmin2026\|Demo MFA code' dist/` must
  succeed for a build to be accepted as production-ready.

## ## Policy owner

Fredrick Ballard (CTO, BIS3 LLC)
This document version: 2026-12-17 (corrections: removed deleted
`rsaService.js` call site; replaced GovCloud CloudFront, which does not
exist in GovCloud, with the API Gateway entry). Original: 2026-12-12
