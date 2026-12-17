/**
 * RiskRadar — POAM Service (Stage 1)
 * localStorage demo mode -> GovCloud RDS production (one env var swap)
 * Controls: CA-5, AU-2, AU-10, RA-3, SI-2, CM-6
 */

import { auditLog } from '../security/auditLogger.js';
import { api, API_CONFIGURED } from '../api/apiClient.js';

const DB_CONFIGURED = !!(typeof import.meta !== 'undefined' && import.meta.env && import.meta.env.VITE_DB_URL);
const STORE_KEY = 'rr_poam_v1';
export const CAT_LEVELS = { 'CAT I': 1, 'CAT II': 2, 'CAT III': 3 };

// Input sanitization — XSS prevention
function sanitize(str) {
  if (typeof str !== 'string') return str;
  let s = str;
  s = s.split('<').join('&lt;');
  s = s.split('>').join('&gt;');
  s = s.split('"').join('&quot;');
  return s.trim().slice(0, 2000);
}

function sanitizeItem(item) {
  const safe = {};
  for (const [k, v] of Object.entries(item)) {
    safe[k] = typeof v === 'string' ? sanitize(v) : v;
  }
  return safe;
}


// Extract actor fields from a full-context actor object ({member, org, role})
// or fall back gracefully for legacy callers passing just a member or a string.
function extractActor(actor) {
  if (!actor) return { actorId: 'demo', actorRole: 'unknown', orgId: 'demo' };
  if (typeof actor === 'string') return { actorId: actor, actorRole: 'unknown', orgId: 'demo' };
  // Full context object { user, member, org, role }
  if (actor.member !== undefined || actor.user !== undefined) {
    return {
      actorId:   actor.user?.email || actor.member?.email || actor.member?.display_name || 'demo',
      actorRole: actor.role || actor.member?.role || 'unknown',
      orgId:     actor.org?.slug || actor.org?.id || 'demo',
    };
  }
  // Legacy: actor is a bare member object
  return {
    actorId:   actor.email || 'demo',
    actorRole: actor.role  || 'unknown',
    orgId:     'demo',
  };
}

export function validatePOAM(item) {
  const errors = [];
  if (!item.weakness || !item.weakness.trim()) errors.push('Weakness name is required');
  if (!item.source || !item.source.trim())   errors.push('Finding source is required');
  if (!item.cat)                             errors.push('CAT level is required');
  if (!item.poc || !item.poc.trim())         errors.push('Point of contact is required');
  if (!item.scheduledDate)                   errors.push('Scheduled completion date is required');
  if (item.cvss && (isNaN(item.cvss) || Number(item.cvss) < 0 || Number(item.cvss) > 10))
    errors.push('CVSS score must be 0.0 to 10.0');
  return errors;
}

function load() {
  try { return JSON.parse(localStorage.getItem(STORE_KEY) || '[]'); } catch { return []; }
}

function save(items) {
  try { localStorage.setItem(STORE_KEY, JSON.stringify(items)); }
  catch(e) { console.error('POAM save failed:', e); }
}

export function getAllPOAMs() {
  // Synchronous accessor, backed by localStorage. Live-mode callers should
  // use getAllPOAMsAsync() which fetches from /api/poam. This sync variant
  // stays for POAM Tracker's current render path; refactor to async is a
  // separate commit after the backend is live.
  return load();
}

// Async accessor: /api/poam when configured, else localStorage.
export async function getAllPOAMsAsync() {
  if (API_CONFIGURED) {
    const r = await api.get('/poam');
    if (r.ok && Array.isArray(r.data)) return r.data;
    console.warn('POAM API fetch failed, using localStorage:', r.error || r.status);
  }
  return load();
}

export async function createPOAM(item, actor) {
  const { actorId, actorRole, orgId } = extractActor(actor);
  const errors = validatePOAM(item);
  if (errors.length) return { success: false, errors };
  const safe = sanitizeItem(item);

  // ── GovCloud path — POST to /poam when API is configured ──────────
  if (API_CONFIGURED) {
    const payload = { ...safe, orgId, createdBy: actorId };
    const r = await api.post('/poam', payload);
    if (r.ok && r.data) {
      // Backend returns the persisted record with its canonical id + poamNumber
      await auditLog('POAM_CREATED', { actorId, actorRole, orgId, targetId: r.data.id,
        details: { poamNumber: r.data.poamNumber, weakness: (r.data.weakness||safe.weakness||'').slice(0,80), cat: safe.cat }
      });
      return { success: true, item: r.data };
    }
    // API failed — fall through to localStorage so UI keeps working.
    // Caller will still see success: true from the localStorage branch
    // below; server-side reconcile happens when connectivity returns.
    console.warn('POAM API create failed, writing to localStorage:', r.error || r.status);
  }

  // ── Legacy localStorage path (also fallback when API fails) ─────────
  const items = load();
  const newItem = Object.assign({}, safe, {
    id: 'poam_' + Date.now() + '_' + Math.random().toString(36).slice(2,7),
    orgId: orgId,
    poamNumber: 'POAM-' + String(items.length + 1).padStart(4, '0'),
    status: 'Ongoing',
    createdAt: new Date().toISOString(),
    createdBy: actorId,
    updatedAt: new Date().toISOString(),
    updatedBy: actorId,
    milestones: safe.milestones || [],
    overdue: new Date(safe.scheduledDate) < new Date(),
  });
  items.push(newItem);
  save(items);
  await auditLog('POAM_CREATED', { actorId, actorRole, orgId, targetId: newItem.id,
    details: { poamNumber: newItem.poamNumber, weakness: newItem.weakness.slice(0,80), cat: newItem.cat }
  });
  return { success: true, item: newItem };
}

export async function updatePOAM(id, changes, actor) {
  const { actorId, actorRole, orgId } = extractActor(actor);
  const items = load();
  const idx = items.findIndex(p => p.id === id);
  if (idx === -1) return { success: false, errors: ['POAM not found'] };
  const safe = sanitizeItem(changes);
  items[idx] = Object.assign({}, items[idx], safe, {
    id,
    updatedAt: new Date().toISOString(),
    updatedBy: actorId,
    overdue: new Date(safe.scheduledDate || items[idx].scheduledDate) < new Date(),
  });
  save(items);
  await auditLog('POAM_UPDATED', { actorId, actorRole, orgId, targetId: id,
    details: { fields: Object.keys(changes) }
  });
  return { success: true, item: items[idx] };
}

export async function deletePOAM(id, actor) {
  const { actorId: _ai, actorRole: _ar, orgId: _oi } = extractActor(actor);
  if (API_CONFIGURED) {
    const r = await api.delete('/poam/' + encodeURIComponent(id));
    if (r.ok) {
      await auditLog('POAM_UPDATED', { actorId: _ai, actorRole: _ar, orgId: _oi, targetId: id, details: { action: 'deleted' } });
      return { success: true };
    }
    console.warn('POAM API delete failed, falling back to localStorage:', r.error || r.status);
  }
  const actorId = (actor && actor.email) ? actor.email : (actor || 'demo');
  const items = load();
  const item = items.find(p => p.id === id);
  if (!item) return { success: false, errors: ['POAM not found'] };
  save(items.filter(p => p.id !== id));
  await auditLog('POAM_DELETED', { actorId, orgId: 'demo', targetId: id,
    details: { poamNumber: item.poamNumber }
  });
  return { success: true };
}

export async function addMilestone(poamId, milestone, actor) {
  const actorId = (actor && actor.email) ? actor.email : (actor || 'demo');
  const items = load();
  const idx = items.findIndex(p => p.id === poamId);
  if (idx === -1) return { success: false, errors: ['POAM not found'] };
  const ms = {
    id: 'ms_' + Date.now(),
    description: sanitize(milestone.description || ''),
    scheduledDate: milestone.scheduledDate,
    status: milestone.status || 'Pending',
    completedDate: milestone.completedDate || null,
    createdAt: new Date().toISOString(),
    createdBy: actorId,
  };
  if (!items[idx].milestones) items[idx].milestones = [];
  items[idx].milestones.push(ms);
  items[idx].updatedAt = new Date().toISOString();
  save(items);
  await auditLog('POAM_MILESTONE_ADDED', { actorId, orgId: 'demo', targetId: poamId,
    details: { milestone: ms.description.slice(0,80) }
  });
  return { success: true, milestone: ms };
}

// Derived fields for eMASS risk triangulation
function relevanceOfThreat(cvss) {
  const n = parseFloat(cvss) || 0;
  if (n >= 7.0) return 'High';
  if (n >= 4.0) return 'Moderate';
  if (n > 0)    return 'Low';
  return '';
}
function likelihoodFromCat(cat) {
  return cat === 'CAT I' ? 'High' : cat === 'CAT II' ? 'Moderate' : cat === 'CAT III' ? 'Low' : '';
}
function impactFromCat(cat) {
  return cat === 'CAT I' ? 'High' : cat === 'CAT II' ? 'Moderate' : cat === 'CAT III' ? 'Low' : '';
}
function residualRiskFromCat(cat) {
  // Pre-mitigation residual risk estimate; ISSM adjusts post-mitigation
  return cat === 'CAT I' ? 'High' : cat === 'CAT II' ? 'Moderate' : cat === 'CAT III' ? 'Low' : '';
}

// eMASS POA&M Template v3.1 column order (official DoD/DISA template).
// Fields the system can auto-populate are filled; fields requiring ISSM
// judgment (Mitigations, Impact Description, Recommendations) are left
// empty for post-export review.
export function exportToCSV(items) {
  const headers = [
    'POA&M Item ID',                       // 1
    'Control Vulnerability Description',   // 2 - Weakness
    'Security Control Number',             // 3 - NIST 800-53 Rev 5 control(s)
    'Office/Org',                          // 4
    'Security Checks',                     // 5 - CCI / STIG Vuln ID
    'Raw Severity Value',                  // 6 - CVSS base score
    'Mitigations',                         // 7 - (ISSM fills)
    'Severity Value',                      // 8 - CAT I/II/III
    'Resources Required',                  // 9
    'Scheduled Completion Date',           // 10
    'Milestone with Completion Date',      // 11
    'Milestone Changes',                   // 12
    'Source Identifying Vulnerability',    // 13 - ACAS/Nessus/STIG/etc
    'Status',                              // 14
    'Comments',                            // 15
    'Relevance of Threat',                 // 16 - derived from CVSS
    'Likelihood',                          // 17 - derived from CAT
    'Impact',                              // 18 - derived from CAT
    'Impact Description',                  // 19 - (ISSM fills)
    'Residual Risk Level',                 // 20 - pre-mitigation estimate
    'Recommendations',                     // 21 - (ISSM fills)
    'Resulting Residual Risk',             // 22 - (ISSM fills post-mitigation)
    'Point of Contact',                    // 23
    'CVE',                                 // 24
    'CVSS',                                // (bonus — unused by eMASS v3.1 but kept)
    'Date Identified',                     // (bonus — when scanner found it)
  ];

  const toRow = (p, ms) => [
    p.poamNumber,
    p.weakness,
    p.control || '',
    p.orgId || '',
    p.stigId || '',
    p.cvss || '',
    '',                                    // Mitigations — ISSM fills
    p.cat,
    p.resources || '',
    p.scheduledDate,
    ms ? (ms.description + ' / ' + (ms.scheduledDate || '')) : '',
    '',                                    // Milestone Changes
    p.source,
    p.status,
    p.comments || '',
    relevanceOfThreat(p.cvss),
    likelihoodFromCat(p.cat),
    impactFromCat(p.cat),
    '',                                    // Impact Description — ISSM fills
    residualRiskFromCat(p.cat),
    '',                                    // Recommendations — ISSM fills
    '',                                    // Resulting Residual Risk — ISSM fills
    p.poc,
    p.cve || '',
    p.cvss || '',
    p.createdAt ? p.createdAt.slice(0, 10) : '',
  ];

  const rows = items.flatMap(p => {
    if (!p.milestones || !p.milestones.length) return [toRow(p, null)];
    return p.milestones.map(ms => toRow(p, ms));
  });

  // CSV injection guard (OWASP): a cell starting with = + - @ TAB or CR is
  // treated as a formula by Excel/LibreOffice. Weakness/description/comments
  // carry scanner-supplied text (Nessus plugin output), so prefix with ' to
  // force text. Numeric CVSS values never start with these characters.
  const esc = v => {
    let t = String(v == null ? '' : v);
    if (/^[=+\-@\t\r]/.test(t)) t = "'" + t;
    return '"' + t.split('"').join('""') + '"';
  };
  const csv = [headers, ...rows].map(r => r.map(esc).join(',')).join('\n');

  // eMASS expects UTF-8 BOM so Excel recognizes special characters
  const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'eMASS_POAM_' + new Date().toISOString().slice(0, 10) + '.csv';
  a.click();
  URL.revokeObjectURL(url);
}

export { DB_CONFIGURED };