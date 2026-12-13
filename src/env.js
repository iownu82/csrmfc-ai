/**
 * CSRMFC AI — Central build-time env flags
 *
 * One place where every demo-mode / backend-mode / auth-mode check lives
 * so the whole app agrees on what "production" means. Vite tree-shakes any
 * component gated on these constants when the gate is compile-time false.
 *
 *   BACKEND_CONFIGURED    — true when the GovCloud backend env vars are set
 *   DEMO_MODE_ENABLED     — true only when VITE_DEMO_MODE === '1' AND the
 *                           backend is NOT configured (dual-gate so a prod
 *                           build cannot ever have demo paths active)
 *   USE_COOKIE_AUTH       — H-8 feature flag. When true, the frontend will
 *                           use the backend's httpOnly-cookie auth flow
 *                           instead of amazon-cognito-identity-js in-browser
 *                           SRP. Default OFF — enables incremental rollout:
 *                             Phase 1 (default): SDK + sessionStorage
 *                                     (persistent XSS target narrowed to
 *                                     current tab)
 *                             Phase 2 (flag on, per env): cookies only;
 *                                     tokens never visible to JS
 *                           Flip with VITE_USE_COOKIE_AUTH=1 at build time
 *                           or set in .env.production.
 *
 * NIST SP 800-53: AC-6, IA-2, IA-5, IA-6, SI-3, SC-23
 */

export const BACKEND_CONFIGURED = !!(
  typeof import.meta !== 'undefined' &&
  import.meta.env?.VITE_COGNITO_POOL_ID &&
  import.meta.env?.VITE_COGNITO_CLIENT_ID &&
  import.meta.env?.VITE_API_URL
);

export const DEMO_MODE_ENABLED = (
  import.meta.env?.VITE_DEMO_MODE === '1' && !BACKEND_CONFIGURED
);

// H-8: cookie-auth cutover flag. Default OFF; set VITE_USE_COOKIE_AUTH=1
// in the environment's .env file to enable the backend-issued-httpOnly-cookie
// auth flow. Documented cutover procedure lives in
// docs/architecture/httpOnly-cookies-migration.md.
export const USE_COOKIE_AUTH = (
  import.meta.env?.VITE_USE_COOKIE_AUTH === '1'
);
