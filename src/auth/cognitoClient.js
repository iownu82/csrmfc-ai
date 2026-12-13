/**
 * CSRMFC AI — Cognito Auth Client
 *
 * Thin wrapper around `amazon-cognito-identity-js` for the GovCloud
 * Cognito pool. Centralizes sign-in, sign-out, token refresh, and
 * current-session access so the rest of the app only talks to
 * `cognito.signIn()` etc., never to the lib directly.
 *
 * Auth flow choice: USER_PASSWORD_AUTH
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
 * Passkey/WebAuthn is the strategic direction (Stage 6C-2 shipped) and
 * will eventually replace password-based signin. This client is the
 * bridge that lets the app leave demo mode before passkey enrollment
 * ships to every user.
 */

import { CognitoUserPool, CognitoUser, AuthenticationDetails, CognitoRefreshToken } from 'amazon-cognito-identity-js';
import { setTokenProvider } from '../api/apiClient.js';

function env() {
  return {
    region:   import.meta.env?.VITE_AWS_REGION       || 'us-gov-west-1',
    poolId:   import.meta.env?.VITE_COGNITO_POOL_ID  || '',
    clientId: import.meta.env?.VITE_COGNITO_CLIENT_ID|| '',
  };
}

export const COGNITO_CONFIGURED = !!(env().poolId && env().clientId);

let _pool = null;
function pool() {
  if (!COGNITO_CONFIGURED) return null;
  if (_pool) return _pool;
  _pool = new CognitoUserPool({
    UserPoolId: env().poolId,
    ClientId:   env().clientId,
    endpoint:   `https://cognito-idp-fips.${env().region}.amazonaws.com/`, // FIPS endpoint
  });
  return _pool;
}

// ── Public API ──────────────────────────────────────────────────────────────

/**
 * Sign in with username/password. USER_PASSWORD_AUTH flow.
 * @returns {Promise<{accessToken,idToken,refreshToken,email,sub,groups}>}
 */
export async function signIn(email, password) {
  if (!COGNITO_CONFIGURED) throw new Error('COGNITO_NOT_CONFIGURED');
  const user = new CognitoUser({ Username: email.trim().toLowerCase(), Pool: pool() });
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
      mfaRequired: () => reject(new Error('MFA_REQUIRED')),       // Phase 2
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
  const user = pool()?.getCurrentUser();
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
export function signOut() {
  const user = pool()?.getCurrentUser();
  if (user) user.signOut();
}

/**
 * Refresh the access token using the refresh token.
 * Called by apiClient on 401.
 */
export async function refresh() {
  const user = pool()?.getCurrentUser();
  if (!user) return null;
  return new Promise((resolve) => {
    user.getSession((err, session) => {
      if (err || !session) { resolve(null); return; }
      const rt = new CognitoRefreshToken({ RefreshToken: session.getRefreshToken().getToken() });
      user.refreshSession(rt, (err2, newSession) => {
        if (err2 || !newSession) { resolve(null); return; }
        resolve(newSession.getAccessToken().getJwtToken());
      });
    });
  });
}

// ── Wire apiClient so it can read tokens without importing this module ──
// Call once at app startup. Cheap no-op in demo mode.
export function wireApiClient() {
  setTokenProvider(
    async () => {
      const s = await currentSession();
      return s?.accessToken || null;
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
