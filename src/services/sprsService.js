/**
 * CSRMFC AI — SPRS Service
 *
 * Load/save a NIST SP 800-171 self-assessment (SPRS record) by systemId.
 *
 *   loadSprsAssessment(systemId)                     → { statuses, metadata } | null
 *   saveSprsAssessment(statuses, metadata, systemId) → fire-and-forget persistence
 *
 * Priority: API (/sprs/:systemId) when VITE_API_URL is set,
 *           otherwise localStorage (demo mode).
 *
 * This file is the only app-side surface that touches SPRS persistence,
 * so when the SPRS backend is live only this file needs to know.
 */

import { api, API_CONFIGURED } from '../api/apiClient.js';

const LOCAL_KEY = (systemId) => 'rr_sprs_' + (systemId || 'default');

export async function loadSprsAssessment(systemId) {
  // GovCloud path
  if (API_CONFIGURED) {
    const r = await api.get('/sprs/' + encodeURIComponent(systemId || 'default'));
    if (r.ok && r.data) return r.data;
    // 404 is a valid "no assessment yet" — treat silently.
    // Any other failure logs a warning and falls through to localStorage.
    if (r.status !== 404) {
      console.warn('SPRS API load failed, falling back:', r.error || r.status);
    }
  }

  // localStorage fallback (also the demo-mode path)
  try {
    const raw = localStorage.getItem(LOCAL_KEY(systemId));
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

export async function saveSprsAssessment(statuses, metadata, systemId) {
  const payload = { statuses, metadata, systemId: systemId || 'default' };

  // GovCloud path
  if (API_CONFIGURED) {
    const r = await api.put('/sprs/' + encodeURIComponent(systemId || 'default'), payload);
    if (r.ok) {
      // Also mirror to localStorage so an offline page refresh still shows the data.
      try { localStorage.setItem(LOCAL_KEY(systemId), JSON.stringify(payload)); } catch {}
      return { success: true };
    }
    console.warn('SPRS API save failed, falling back:', r.error || r.status);
  }

  // localStorage fallback
  try {
    localStorage.setItem(LOCAL_KEY(systemId), JSON.stringify(payload));
  } catch(e) {
    console.warn('SPRS localStorage save failed:', e);
  }
  return { success: true };
}
