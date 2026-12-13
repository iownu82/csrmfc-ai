/**
 * CSRMFC AI — Central build-time env flags
 *
 * One place where every demo-mode / backend-mode check lives so the whole
 * app agrees on what "production" means. Vite tree-shakes any component
 * gated on these constants when the gate is compile-time false.
 *
 *   BACKEND_CONFIGURED — true when the GovCloud backend env vars are set
 *   DEMO_MODE_ENABLED  — true only when VITE_DEMO_MODE === '1' AND the
 *                        backend is NOT configured (dual-gate so a prod
 *                        build cannot ever have demo paths active)
 *
 * NIST SP 800-53: AC-6, IA-2, IA-5, IA-6, SI-3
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
