/**
 * CSRMFC AI — SPRS Service
 *
 * Dual-path load/save for SPRS assessments.
 *
 *   loadSprsAssessment(systemId)         - returns { statuses, metadata } | null
 *   saveSprsAssessment(statuses, meta, systemId) - fire-and-forget persistence
 *
 * Priority: API (/api/sprs/:systemId) when VITE_API_URL is set,
 *           otherwise legacy Supabase helpers,
 *           otherwise localStorage.
 *
 * This file is the clean seam between SPRSCalculator.jsx and whichever
 * backend is live. When step 9 deletes src/supabase.js, this is the only
 * place that needs to drop the legacy branch.
 */

import { api, API_CONFIGURED } from '../api/apiClient.js';
import { loadSprsAssessment as supaLoad, saveSprsAssessment as supaSave } from '../supabase.js';

const LOCAL_KEY = (systemId) => 'rr_sprs_' + (systemId || 'default');

export async function loadSprsAssessment(systemId) {
  // GovCloud path
  if (API_CONFIGURED) {
    const r = await api.get('/sprs/' + encodeURIComponent(systemId || 'default'));
    if (r.ok && r.data) return r.data;
    console.warn('SPRS API load failed, falling back:', r.error || r.status);
  }

  // Legacy Supabase path (preserved until step 9)
  try {
    const supa = await supaLoad(systemId);
    if (supa) return supa;
  } catch(e) {
    console.warn('SPRS Supabase load failed, falling back:', e?.message || e);
  }

  // localStorage fallback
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
    if (r.ok) return { success: true };
    console.warn('SPRS API save failed, falling back:', r.error || r.status);
  }

  // Legacy Supabase path
  try {
    await supaSave(statuses, metadata, systemId);
  } catch(e) {
    console.warn('SPRS Supabase save failed, falling back to localStorage:', e?.message || e);
  }

  // Also write to localStorage so UI survives a page refresh in demo mode
  try {
    localStorage.setItem(LOCAL_KEY(systemId), JSON.stringify(payload));
  } catch(e) {
    console.warn('SPRS localStorage save failed:', e);
  }
  return { success: true };
}
