/**
 * CSRMFC AI — Audit Logger
 *
 * Client-side audit log writer.
 *   - When API is configured: POST to the GovCloud /audit Lambda
 *     (backed by RDS audit_log, append-only, AU-9 enforced at DB layer).
 *   - Always: mirror to localStorage so the UI survives a backend outage
 *     and demo mode (no API configured) still records events.
 *
 * Every privileged action must call auditLog().
 * AU-2: Event logging | AU-9: Protection | AU-10: Non-repudiation
 */

import { api, API_CONFIGURED } from '../api/apiClient.js';

const DEMO_LOG_KEY = 'rr_audit_log';
const MAX_DEMO_ENTRIES = 500;

export const EVENTS = {
  LOGIN_SUCCESS:      'LOGIN_SUCCESS',
  LOGIN_FAIL:         'LOGIN_FAIL',
  LOGIN_LOCKED:       'ACCOUNT_LOCKED',
  LOGIN_UNLOCKED:     'ACCOUNT_UNLOCKED',
  LOGOUT:             'LOGOUT',
  SESSION_EXPIRED:    'SESSION_EXPIRED',
  MFA_SUCCESS:        'MFA_SUCCESS',
  MFA_FAIL:           'MFA_FAIL',
  ROB_ACCEPTED:       'ROB_ACCEPTED',
  ORG_CREATED:        'ORG_CREATED',
  TOKEN_GENERATED:    'BOOTSTRAP_TOKEN_GENERATED',
  TOKEN_USED:         'BOOTSTRAP_TOKEN_USED',
  TOKEN_EXPIRED:      'BOOTSTRAP_TOKEN_EXPIRED',
  ISSM_CREATED:       'ISSM_ACCOUNT_CREATED',
  ISSO_INVITED:       'ISSO_INVITE_SENT',
  ISSO_CREATED:       'ISSO_ACCOUNT_CREATED',
  CERT_UPLOADED:      'CYBER_CERT_UPLOADED',
  CERT_VERIFIED:      'CYBER_CERT_VERIFIED',
  CERT_EXPIRED:       'CYBER_CERT_EXPIRED',
  POAM_CREATED:       'POAM_ITEM_CREATED',
  POAM_UPDATED:       'POAM_ITEM_UPDATED',
  SPRS_SCORED:        'SPRS_SCORE_CALCULATED',
  ISO_GENERATED:      'DVD_ISO_GENERATED',
  SAFE_TRANSFER:      'DOD_SAFE_TRANSFER_INITIATED',
};

function writeLocal(entry) {
  try {
    const existing = JSON.parse(localStorage.getItem(DEMO_LOG_KEY) || '[]');
    existing.unshift(entry);
    if (existing.length > MAX_DEMO_ENTRIES) existing.splice(MAX_DEMO_ENTRIES);
    localStorage.setItem(DEMO_LOG_KEY, JSON.stringify(existing));
  } catch(e) {
    console.warn('Audit log localStorage write failed:', e);
  }
}

/**
 * Write an audit log entry.
 * @param {string} action - EVENTS constant
 * @param {object} ctx - { actorId, actorRole, orgId, targetId, details, ip }
 */
export async function auditLog(action, ctx = {}) {
  const entry = {
    id:          crypto.randomUUID ? crypto.randomUUID() : Date.now().toString(36),
    action,
    actor_id:    ctx.actorId    || 'demo',
    actor_role:  ctx.actorRole  || 'unknown',
    org_id:      ctx.orgId      || 'demo',
    target_id:   ctx.targetId   || null,
    ip_address:  ctx.ip         || 'client',
    details:     ctx.details    || {},
    created_at:  new Date().toISOString(),
    // SHA-256 chain: in production, server computes hash of (prev_hash + entry)
    // Client writes the entry; server handles hash chaining (AU-9)
  };

  // ── GovCloud path — POST to Lambda /audit when configured ────────────
  if (API_CONFIGURED) {
    try {
      const r = await api.post('/audit', entry, { timeoutMs: 5000 });
      if (import.meta.env?.DEV) {
        const tag = r.ok ? '[AUDIT->API]' : '[AUDIT->API-FAIL]';
        import.meta.env.DEV && console.log('%c' + tag, 'color:' + (r.ok?'#00cc66':'#cc6666') + ';font-weight:bold', action, r.status, r.error || 'ok');
      }
      if (r.ok) return entry;
      // API failed — fall through to localStorage mirror so the event is
      // not lost. Audit is append-only in the backend (AU-9).
    } catch(e) {
      console.error('Audit log API write failed:', e);
      // fall through
    }
  }

  // ── Local mirror (always-on fallback + demo mode) ────────────────────
  writeLocal(entry);
  if (import.meta.env?.DEV) {
    import.meta.env.DEV && console.log('%c[AUDIT]', 'color:#00cc66;font-weight:bold', action, entry);
  }
  return entry;
}

/**
 * Read audit log entries from localStorage mirror.
 * In production, authoritative reads go through the GovCloud /audit Lambda
 * directly from whichever component needs them.
 */
export function getAuditLog() {
  try {
    return JSON.parse(localStorage.getItem(DEMO_LOG_KEY) || '[]');
  } catch { return []; }
}
