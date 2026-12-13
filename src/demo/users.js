/**
 * CSRMFC AI — Demo User Fixtures
 *
 * Fixed demo user objects for walk-through builds. **NEVER imported into
 * production runtime code paths.** Auth.jsx gates every reference to this
 * module behind `DEMO_MODE_ENABLED`, which is compile-time false in any
 * build where either:
 *   - VITE_DEMO_MODE is not exactly the string "1", OR
 *   - the GovCloud backend env vars (VITE_COGNITO_POOL_ID, VITE_COGNITO_CLIENT_ID,
 *     VITE_API_URL) are all set
 *
 * Under both of those conditions, Vite's tree-shaking eliminates every import
 * of this file from the production bundle. The demo credentials below never
 * reach a production viewer's browser.
 *
 * To seed real demo users in Cognito instead of using these fixtures:
 *   aws cognito-idp admin-create-user \
 *     --user-pool-id us-gov-west-1_0VaQnbcFH \
 *     --username demo-issm@example.gov \
 *     --user-attributes Name=email,Value=demo-issm@example.gov Name=email_verified,Value=true \
 *     --temporary-password '<GENERATED_RANDOM_PASSWORD>'
 *   aws cognito-idp admin-set-user-password \
 *     --user-pool-id us-gov-west-1_0VaQnbcFH \
 *     --username demo-issm@example.gov \
 *     --password '<PERMANENT_PASSWORD>' --permanent
 *
 * Audit controls touched by removing hard-coded creds from production:
 *   AC-6  Least Privilege — no built-in elevated account
 *   IA-2  Identification and Authentication — forces real Cognito flow
 *   IA-5  Authenticator Management — no hard-coded password values
 *   IA-6  Authenticator Feedback — real MFA via Cognito, not UI-displayed code
 */

// NOTE: These objects are intentionally non-exported-by-default and
// referenced only from a conditionally-compiled path in Auth.jsx.
export const DEMO_ISSM = Object.freeze({
  email: 'admin@ballardis3.com',
  pass:  'DemoAdmin2026',
  mfa:   '000000',
  role:  'issm',
  name:  'Fredrick Ballard',
  org:   'Ballard IS3',
  slug:  'ballard-is3',
  cyber: '2027-01-15',
});

export const DEMO_SA = Object.freeze({
  email: 'sysadmin@ballardis3.com',
  pass:  'DemoAdmin2026',
  mfa:   '000000',
  role:  'sysadmin',
  name:  'Demo SysAdmin',
  org:   'Ballard IS3',
  slug:  'ballard-is3',
  cyber: '2027-01-15',
});

export const DEMO_ISSO = Object.freeze({
  email: 'isso@ballardis3.com',
  pass:  'DemoAdmin2026',
  mfa:   '000000',
  role:  'isso',
  name:  'Demo ISSO',
  org:   'Ballard IS3',
  slug:  'ballard-is3',
  cyber: '2027-01-15',
});

export const DEMO_USERS = [DEMO_ISSM, DEMO_SA, DEMO_ISSO];

/** True if the given email matches any demo fixture. Case-insensitive. */
export function isDemoEmail(email) {
  if (!email) return false;
  const lc = String(email).trim().toLowerCase();
  return DEMO_USERS.some((u) => u.email === lc);
}

/**
 * True if (email, password) matches a demo fixture. Returns the matched user
 * or null. Caller MUST have gated the call behind DEMO_MODE_ENABLED already —
 * this function does not perform that check.
 */
export function matchDemoCredentials(email, password) {
  if (!email || !password) return null;
  const lc = String(email).trim().toLowerCase();
  return DEMO_USERS.find((u) => u.email === lc && u.pass === password) || null;
}

/** True if the given 6-digit code matches any demo MFA (all are "000000"). */
export function isDemoMfaCode(code) {
  return code === DEMO_ISSM.mfa;
}
