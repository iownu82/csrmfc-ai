/**
 * Threat-intel feed service.
 *
 * Reads GET /feeds/threat-intel from the CSRMFC AI API (JWT via apiClient).
 * Feeds are fetched server-side by the threat-intel Lambda; the browser
 * never contacts a feed host or a third-party proxy (SC-7, SA-9).
 *
 * There is no demo or sample data: without a configured API, or on any
 * failure, the caller gets { ok:false } and shows "temporarily unavailable".
 */

import { api, API_CONFIGURED } from '../api/apiClient.js';
import { normalizeThreatIntel } from '../utils/threatIntel.js';

export const THREAT_INTEL_PATH = '/feeds/threat-intel';

export async function fetchThreatIntel() {
  if (!API_CONFIGURED) return { ok: false, reason: 'API_NOT_CONFIGURED' };
  const r = await api.get(THREAT_INTEL_PATH);
  if (!r.ok) return { ok: false, reason: r.error || `HTTP_${r.status}` };
  const data = normalizeThreatIntel(r.data);
  if (!data) return { ok: false, reason: 'BAD_PAYLOAD' };
  return { ok: true, ...data };
}
