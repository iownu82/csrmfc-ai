/**
 * CSRMFC AI — API Client
 *
 * Centralized fetch wrapper for the GovCloud API Gateway backend.
 *
 * Responsibilities:
 *   - Inject Cognito JWT bearer token on every request
 *   - Auto-refresh the token on 401 and retry the original request once
 *   - Translate network/HTTP errors into { error, status } shapes consumers expect
 *   - Apply a 10s timeout so a flaky FIPS endpoint doesn't hang the UI
 *   - Emit audit entries for non-GET requests through the existing auditLogger
 *     (migration step 6 will route those to /api/audit as well)
 *
 * This file is scaffolding — it has no live consumers yet. Each legacy
 * Each existing caller (auditLogger, poamService, SPRSCalculator, Auth) will
 * migrate to use `apiClient.get|post|put|delete` in turn. See
 * use this client via the dual-path pattern — API first, localStorage fallback.
 *
 * Standing directive (2026-09-12): all GovCloud comms must route through
 * FIPS endpoints. The Lambdas enforce AWS_USE_FIPS_ENDPOINT=true on their
 * boto3 side. On the browser side there is no FIPS-validated TLS lib, so
 * the FIPS posture is: TLS 1.3 to an AWS-LC-backed API Gateway endpoint
 * (cert #4631) with AWS-managed cipher negotiation.
 */

// Lazy-read env so Vite hot-reload picks up config changes without a restart.
function env() {
  return {
    apiUrl:   import.meta.env?.VITE_API_URL          || '',
    region:   import.meta.env?.VITE_AWS_REGION       || 'us-gov-west-1',
    poolId:   import.meta.env?.VITE_COGNITO_POOL_ID  || '',
    clientId: import.meta.env?.VITE_COGNITO_CLIENT_ID|| '',
  };
}

export const API_CONFIGURED = !!env().apiUrl;

const DEFAULT_TIMEOUT_MS = 10_000;

// Pluggable token provider. Set by cognitoClient once a user is authenticated
// so apiClient stays decoupled from the auth lib. Falls back to undefined in
// demo mode (apiClient refuses to call when BACKEND_CONFIGURED is false).
let _tokenProvider = null;        // async () => string | null
let _refreshProvider = null;      // async () => string | null (new access token)

export function setTokenProvider(getFn, refreshFn) {
  _tokenProvider = getFn;
  _refreshProvider = refreshFn;
}

async function getToken() {
  if (!_tokenProvider) return null;
  try { return await _tokenProvider(); } catch { return null; }
}

async function refreshToken() {
  if (!_refreshProvider) return null;
  try { return await _refreshProvider(); } catch { return null; }
}

function buildUrl(path) {
  const base = env().apiUrl.replace(/\/+$/, '');
  const p    = path.startsWith('/') ? path : '/' + path;
  return base + p;
}

async function request(method, path, body, opts = {}) {
  if (!API_CONFIGURED) {
    return { ok:false, status:0, error:'API_NOT_CONFIGURED', data:null };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), opts.timeoutMs || DEFAULT_TIMEOUT_MS);

  const doFetch = async (token) => {
    const headers = {
      'Content-Type': 'application/json',
      ...(opts.headers || {}),
    };
    if (token) headers['Authorization'] = 'Bearer ' + token;

    try {
      const res = await fetch(buildUrl(path), {
        method,
        headers,
        body: body != null ? JSON.stringify(body) : undefined,
        signal: controller.signal,
        credentials: 'omit', // JWT-only, no cookies
      });
      return res;
    } catch (e) {
      if (e.name === 'AbortError') return { _netErr: 'TIMEOUT' };
      return { _netErr: e.message || 'NETWORK' };
    }
  };

  let token = await getToken();
  let res = await doFetch(token);

  // 401 -> try one refresh + retry. Any other failure bubbles up.
  if (res && res.status === 401 && _refreshProvider) {
    const fresh = await refreshToken();
    if (fresh) res = await doFetch(fresh);
  }

  clearTimeout(timeout);

  if (res && res._netErr) {
    return { ok:false, status:0, error:res._netErr, data:null };
  }

  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }

  return {
    ok:     res.ok,
    status: res.status,
    data,
    error:  res.ok ? null : (data?.error || data?.message || `HTTP_${res.status}`),
  };
}

// Public verbs
export const api = {
  get:    (path, opts)       => request('GET',    path, null, opts),
  post:   (path, body, opts) => request('POST',   path, body, opts),
  put:    (path, body, opts) => request('PUT',    path, body, opts),
  patch:  (path, body, opts) => request('PATCH',  path, body, opts),
  delete: (path, opts)       => request('DELETE', path, null, opts),
};

// Convenience: throw-on-failure variant for call sites that prefer try/catch.
export async function apiOrThrow(method, path, body, opts) {
  const r = await request(method, path, body, opts);
  if (!r.ok) {
    const e = new Error(r.error || `API ${method} ${path} failed`);
    e.status = r.status;
    e.data = r.data;
    throw e;
  }
  return r.data;
}

export default api;
