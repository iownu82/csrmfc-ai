# httpOnly Cookie Auth Migration (HIGH-8)

## Status

**Phase 1 — SHIPPED tonight (2026-12-13):**
- Strong CSP meta tag on `index.html` (dev + prod profiles via Vite plugin)
- API-response CSP tightened: `base-uri 'none'; form-action 'none'` added
- Backend `_shared/csrf.py` — double-submit cookie validation module
- `SessionStorageAdapter` for Cognito SDK — tokens moved from `localStorage` to `sessionStorage`
- One-shot migration helper `migrateLocalStorageToSession()` wired into `main.jsx`
- Backend feature flag `USE_COOKIE_AUTH` — when set on a Lambda, that Lambda's responses will carry `Access-Control-Allow-Credentials: true` so the browser attaches session cookies cross-origin
- Frontend feature flag `VITE_USE_COOKIE_AUTH` — gates the cookie-auth code path in the frontend (not yet wired to a code branch; this doc tells you how)

**Phase 2 — DEFERRED, this document is the cutover runbook:**
- Backend auth-login + auth-mfa + auth-refresh ISSUE httpOnly cookies on success
- Frontend uses `credentials: 'include'` + `X-CSRF-Token` header
- Frontend drops `amazon-cognito-identity-js` as the auth transport
- CSRF validation enforced on every state-changing route
- `localStorage` token persistence deleted

## Why we did it this way

The audit finding for H-8 lumped "httpOnly cookies + CSP" as 6 hours of work.
In practice the two halves have very different risk profiles:

- CSP + sessionStorage migration + CSRF module = low-risk, additive, and
  improves posture immediately even without a cutover. Shippable at 11:50 PM
  without breaking login.
- Full httpOnly-cookie cutover = replaces the auth transport. A bad commit
  takes the login flow offline for every user. Needs daylight review + a
  rollback that doesn't depend on a hot patch.

Phase 1 reduces the XSS exposure window from "permanent" (localStorage) to
"current tab lifetime" (sessionStorage) and lays every rail the full
migration needs. Phase 2 is a controlled flip.

## XSS blast radius before vs. after

| State | Where tokens live | XSS exfil window |
|---|---|---|
| Pre-H-8 | `localStorage` | Permanent until explicit logout |
| Phase 1 (default now) | `sessionStorage` (per tab) | Current tab lifetime |
| Phase 2 (full cutover) | `httpOnly` cookie, invisible to JS | **None** (JS cannot read the token) |

## Phase 2 plan

### Step 1 — Extend backend to ISSUE cookies on successful auth

The cookie builders already exist in `backend-lambdas/_shared/cookies.py`.
What's missing is each auth-success path returning them. Edit the following
Lambdas:

- `backend-lambdas/auth-login/handler.py` — add cookies on the
  `AuthenticationResult` path (Step 2b: when Cognito returns tokens without
  requiring a challenge).
- `backend-lambdas/auth-verify-srp/handler.py` — same, on successful SRP
  completion.
- `backend-lambdas/auth-mfa/handler.py` — same, on successful MFA.
- `backend-lambdas/auth-refresh/handler.py` — rotate access + id cookies
  (refresh cookie stays).
- `backend-lambdas/auth-passkey-auth-verify/handler.py` — same, on passkey
  completion.
- `backend-lambdas/auth-logout/handler.py` — return
  `clear_session_cookies()`.

Pattern for each:

```python
from cookies import build_session_cookies
from csrf import generate_csrf_token

# ... inside the success branch ...
csrf = generate_csrf_token()
set_cookies = build_session_cookies(
    access_token=auth_result["AccessToken"],
    refresh_token=auth_result["RefreshToken"],
    csrf_token=csrf,
    id_token=auth_result["IdToken"],
)
return success(
    data={
        # Keep the response body shape the frontend expects today
        # (tokens included). Flip to omitting tokens from the body in
        # Step 4 once all clients are on cookies.
        "accessToken": auth_result["AccessToken"],
        "idToken": auth_result["IdToken"],
        "csrfToken": csrf,  # NEW — frontend reads this for X-CSRF-Token header
    },
    cookies=set_cookies,
    event=event,
    allowed_methods="POST,OPTIONS",
)
```

Each Lambda's SAM template must set `USE_COOKIE_AUTH: "1"` in Environment
so `responses.py` flips `Access-Control-Allow-Credentials` to `true` for
that Lambda's responses. Lambdas that don't need credentials stay as-is.

### Step 2 — Wire CSRF enforcement on state-changing routes

For every handler that does POST/PUT/PATCH/DELETE on a session-authenticated
route, add CSRF verification BEFORE the business logic:

```python
from csrf import verify_csrf, CSRFError

def lambda_handler(event, context):
    try:
        verify_csrf(event)
    except CSRFError as e:
        return forbidden(str(e), event=event, allowed_methods="POST,OPTIONS")

    # ... existing handler ...
```

`verify_csrf` auto-exempts:
- GET/HEAD/OPTIONS (read-only)
- Paths in `_DEFAULT_EXEMPT_PATHS` (login/SRP/forgot/reset — pre-session flows)
- Pure bearer-token requests with no `bis3_*` session cookies (API clients)

So only cookie-authenticated browser calls on mutating routes trip the check.

### Step 3 — Frontend: swap transport under the feature flag

Create `src/auth/cookieAuthClient.js`. It mirrors the `cognitoClient.js`
public API (`signIn`, `signOut`, `currentSession`, `refresh`, `wireApiClient`)
but talks to the backend over `fetch()` with `credentials: 'include'`.

Where `cognitoClient.js` returns `{ accessToken, idToken, refreshToken }`,
`cookieAuthClient.js` returns `{ csrfToken, user }` — the tokens are set as
cookies by the backend and are invisible here.

`apiClient.js` picks which client by env flag:

```js
import * as cognitoClient from '../auth/cognitoClient.js'
import * as cookieClient from '../auth/cookieAuthClient.js'
import { USE_COOKIE_AUTH } from '../env.js'

export const auth = USE_COOKIE_AUTH ? cookieClient : cognitoClient
```

Every `fetch()` in `apiClient.js` gets `credentials: 'include'` and attaches
`X-CSRF-Token: <csrf_from_cookie>` on state-changing methods when
`USE_COOKIE_AUTH` is true.

### Step 4 — Stop issuing tokens in response bodies

Once Phase 3 is deployed in every environment and the feature flag is on
globally:

- Remove `accessToken` / `idToken` / `refreshToken` from JSON response
  bodies in auth-login / auth-verify-srp / auth-mfa / auth-refresh /
  auth-passkey-auth-verify. Keep `csrfToken` — the frontend reads it from
  the response body OR from the `bis3_csrf` cookie (both carry the same
  value).
- Delete `cognitoClient.js` and `sessionStorageAdapter.js`.
- Delete the SDK dependency from `package.json`.

Phase 1's `migrateLocalStorageToSession()` can also be deleted at this
point — nobody will have localStorage tokens left.

## Rollback

Phase 2 is designed to be reversible by env-var flip:

- Set `VITE_USE_COOKIE_AUTH=0` in the frontend build and redeploy — frontend
  reverts to `cognitoClient.js`.
- Set `USE_COOKIE_AUTH=0` on the auth Lambdas and redeploy — backend stops
  setting `Access-Control-Allow-Credentials: true`; cookies are ignored by
  the browser; bearer header continues to work.
- CSRF enforcement (Step 2) stays active — the `verify_csrf()` function
  auto-exempts bearer-only requests, so it's a no-op for the rolled-back
  clients.

If a partial rollout breaks something user-visible, the frontend flag flip
is a `vite build && deploy`. No database migration. No Cognito change. No
Lambda redeploy strictly required if you flip only the frontend — bearer
and cookie paths coexist on the backend.

## Audit evidence

For the SSP update:

- **AC-12 Session Termination** — tokens live in sessionStorage (tab scope);
  tab close terminates the session. After Phase 2: cookies expire at their
  Max-Age (1h access, 30d refresh) and are cleared on `/auth/logout`.
- **SC-23 Session Authenticity** — Phase 2 adds `SameSite=Strict` cookies
  bound to the API domain. No third-party origin can cause the cookies to
  be attached to a cross-site request.
- **SI-10 Information Input Validation** — Phase 1 adds strong CSP; Phase 2
  adds server-side CSRF validation via `_shared/csrf.py`.
- **IA-5 Authenticator Management** — Phase 2 removes JS reachability of
  the authenticator (token), eliminating a XSS exfil path entirely.

## Open items

1. **CSP violation reporting** — the `report-uri` directive in the prod
   CSP is commented out. A dedicated `/api/csp-report` Lambda is worth a
   follow-up ticket; it catches misconfigured CSP + real attacks.
2. **Refresh-token rotation** — Cognito's refresh tokens are long-lived
   (30d). Phase 2 should layer a rotating refresh-token pattern (Cognito
   doesn't do this natively; a per-request token replacement is possible
   with our cookie layer).
3. **CORS origin pinning** — currently relies on `ALLOWED_ORIGINS` env
   allowlist. Confirm this list is per-env in staging/prod before Phase 2.
