/**
 * CSRMFC AI — Cognito Auth Client
 *
 * Thin wrapper around `amazon-cognito-identity-js` for the GovCloud
 * Cognito pool. Centralizes sign-in, sign-out, token refresh, and
 * current-session access so the rest of the app only talks to
 * `cognito.signIn()` etc., never to the lib directly.
 *
 * ── Dynamic-import pattern ──
 *   amazon-cognito-identity-js references Node globals (`global`,
 *   `Buffer`, `process`) that aren't defined in a vanilla Vite browser
 *   build. A static top-level `import` evaluates the lib at page load
 *   and crashes the whole app before React mounts.
 *
 *   So we load the lib lazily, inside the functions that need it.
 *   In demo mode nothing calls signIn/currentSession/refresh, so the
 *   lib never loads and the app boots clean. When a real sign-in
 *   fires, we load it once and cache the handle.
 *
 * ── Auth flow choice: USER_PASSWORD_AUTH ──
 *   NOT USER_SRP_AUTH, because amazon-cognito-identity-js's SRP
 *   implementation is on the UNVALIDATED crypto list from the
 *   2026-09-12 FIPS inventory. USER_PASSWORD_AUTH sends credentials
 *   over TLS to a FIPS-validated AWS-LC endpoint (cert #4631) and lets
 *   Cognito validate them server-side with validated crypto, which
 *   satisfies SC-13 / FIPS 140-3 for this hop.
 *
 *   Tradeoff: slightly weaker against passive TLS compromise than SRP,
 *   but acceptable given the FIPS-validated TLS to a Cognito endpoint
 *   whose auth logic itself is validated. Documented for the eMASS
 *   POA&M so the auditor sees the deliberate choice.
 *
 * ── Token storage: sessionStorage (H-8) ──
 *   The SDK defaults to localStorage, which survives tab close + browser
 *   restart and gives any XSS payload a permanent exfiltration target.
 *   We pass SessionStorageAdapter so the tokens live only until the tab
 *   is closed. This is the max XSS-surface reduction we can ship without
 *   the full httpOnly-cookie cutover (tracked under USE_COOKIE_AUTH flag).
 *
 * Passkey/WebAuthn is the strategic direction (Stage 6C-2 shipped) and
 * will eventually replace password-based signin. This client is the
 * bridge that lets the app leave demo mode before passkey enrollment
 * ships to every user.
 */

import { setTokenProvider } from '../api/apiClient.js';
import { SessionStorageAdapter } from './sessionStorageAdapter.js';

function env() {
  return {
    region:   import.meta.env?.VITE_AWS_REGION       || 'us-gov-west-1',
    poolId:   import.meta.env?.VITE_COGNITO_POOL_ID  || '',
    clientId: import.meta.env?.VITE_COGNITO_CLIENT_ID|| '',
  };
}

export const COGNITO_CONFIGURED = !!(env().poolId && env().clientId);

// ── Lazy lib loader ─────────────────────────────────────────────────────────
// Cached module handle so we only pay the import cost once.
let _lib = null;
async function lib() {
  if (_lib) return _lib;
  _lib = await import('amazon-cognito-identity-js');
  return _lib;
}

let _pool = null;
async function pool() {
  if (!COGNITO_CONFIGURED) return null;
  if (_pool) return _pool;
  const { CognitoUserPool } = await lib();
  _pool = new CognitoUserPool({
    UserPoolId: env().poolId,
    ClientId:   env().clientId,
    endpoint:   `https://cognito-idp-fips.${env().region}.amazonaws.com/`, // FIPS endpoint
    // H-8: narrow token XSS exposure from localStorage (permanent) to
    // sessionStorage (tab-scoped). Full httpOnly-cookie migration is
    // tracked under USE_COOKIE_AUTH feature flag.
    Storage: SessionStorageAdapter,
  });
  return _pool;
}

// ── Public API ──────────────────────────────────────────────────────────────

/**
 * Sign in with username/password. USER_PASSWORD_AUTH flow.
 */
export async function signIn(email, password) {
  if (!COGNITO_CONFIGURED) throw new Error('COGNITO_NOT_CONFIGURED');
  const { CognitoUser, AuthenticationDetails } = await lib();
  const p = await pool();
  const user = new CognitoUser({
    Username: email.trim().toLowerCase(),
    Pool: p,
    Storage: SessionStorageAdapter,  // H-8: match pool storage
  });
  user.setAuthenticationFlowType('USER_PASSWORD_AUTH');
  const details = new AuthenticationDetails({ Username: email, Password: password });

  return new Promise((resolve, reject) => {
    user.authenticateUser(details, {
      onSuccess: (session) => {
        const payload = session.getIdToken().decodePayload() || {};
        resolve({
          accessToken:  session.getAccessToken().getJwtToken(),
          idToken:      session.getIdToken().getJwtToken(),
          refreshToken: session.getRefreshToken().getToken(),
          email:        payload.email || email,
          sub:          payload.sub,
          groups:       payload['cognito:groups'] || [],
          _user:        user,
        });
      },
      onFailure: (err) => reject(err),
      mfaRequired: () => reject(new Error('MFA_REQUIRED')),
      newPasswordRequired: () => reject(new Error('NEW_PASSWORD_REQUIRED')),
    });
  });
}

/**
 * Pull the stored session (if any) and return the current access token
 * plus profile claims. Use after a page reload before showing login.
 */
export async function currentSession() {
  if (!COGNITO_CONFIGURED) return null;
  const p = await pool();
  const user = p?.getCurrentUser();
  if (!user) return null;
  return new Promise((resolve) => {
    user.getSession((err, session) => {
      if (err || !session?.isValid()) { resolve(null); return; }
      const payload = session.getIdToken().decodePayload() || {};
      resolve({
        accessToken:  session.getAccessToken().getJwtToken(),
        idToken:      session.getIdToken().getJwtToken(),
        refreshToken: session.getRefreshToken().getToken(),
        email:        payload.email,
        sub:          payload.sub,
        groups:       payload['cognito:groups'] || [],
        _user:        user,
      });
    });
  });
}

/** Clear tokens + end the session. */
export async function signOut() {
  if (!COGNITO_CONFIGURED) return;
  const p = await pool();
  const user = p?.getCurrentUser();
  if (user) user.signOut();
  // H-8: belt-and-suspenders — nuke any residual tokens in our namespace.
  try { SessionStorageAdapter.clear(); } catch {}
}

/**
 * Refresh the access token using the refresh token.
 * Called by apiClient on 401.
 */
export async function refresh() {
  if (!COGNITO_CONFIGURED) return null;
  const { CognitoRefreshToken } = await lib();
  const p = await pool();
  const user = p?.getCurrentUser();
  if (!user) return null;
  return new Promise((resolve) => {
    user.getSession((err, session) => {
      if (err || !session) { resolve(null); return; }
      const rt = new CognitoRefreshToken({ RefreshToken: session.getRefreshToken().getToken() });
      user.refreshSession(rt, (err2, newSession) => {
        if (err2 || !newSession) { resolve(null); return; }
        // Return the refreshed ID token — see wireApiClient() for why.
        resolve(newSession.getIdToken().getJwtToken());
      });
    });
  });
}

// ── Wire apiClient so it can read tokens without importing this module ──
// Call once at app startup. Cheap no-op in demo mode — the callbacks are
// never invoked unless VITE_API_URL is set AND apiClient hits a 401.
//
// ⚠ TOKEN CHOICE: we send the ID token (not the access token) in the
// Authorization: Bearer header because backend-lambdas/_shared/cookies.py
// treats bearer_token as the ID token, and _shared/jwt_verifier.verify_id_token
// enforces token_use == "id" + audience == client_id. Sending the access
// token here produces a 401 (JWT verification failed) on every request.
// Also: the ID token carries custom:tenant_id and custom:role claims, which
// is what the handlers actually need for AC-3 tenant isolation.
export function wireApiClient() {
  setTokenProvider(
    async () => {
      const s = await currentSession();
      return s?.idToken || null;
    },
    async () => await refresh()
  );
}

export default {
  COGNITO_CONFIGURED,
  signIn,
  currentSession,
  signOut,
  refresh,
  wireApiClient,
};
