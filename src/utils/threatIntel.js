/**
 * Threat-intel feed: pure helpers for normalizing GET /feeds/threat-intel.
 *
 * The API already strips HTML and validates links at ingest. The browser
 * still treats the payload as untrusted (defense in depth, SI-10):
 *   - every rendered field must be a string, length-capped
 *   - links are kept only when they are https: URLs
 *   - CVE ids are re-validated against the CVE pattern
 *   - unknown feed status values are treated as "unavailable"
 * Components render these values as React text nodes only (no innerHTML).
 *
 * Dates arrive as ISO 8601 UTC ("...Z") and are displayed in the viewer's
 * local time zone.
 */

export const CVE_ID_RE = /^CVE-20\d{2}-\d{4,7}$/;
const MAX = { title: 300, summary: 1000, author: 120, label: 80, id: 64 };
const STATUSES = new Set(['ok', 'unavailable']);

function str(v, max) {
  if (typeof v !== 'string') return null;
  const s = v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  if (!s) return null;
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}

export function safeHttpsUrl(v) {
  if (typeof v !== 'string' || v.length > 2048) return null;
  try {
    const u = new URL(v);
    return u.protocol === 'https:' && u.hostname ? u.href : null;
  } catch {
    return null;
  }
}

export function parseUtc(v) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v)) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function nvdUrl(cve) {
  return CVE_ID_RE.test(cve) ? `https://nvd.nist.gov/vuln/detail/${cve}` : null;
}

function normalizeItem(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const title = str(raw.title, MAX.title);
  const id = str(raw.id, MAX.id);
  if (!title || !id) return null;
  const cves = Array.isArray(raw.cves)
    ? [...new Set(raw.cves.filter(c => typeof c === 'string' && CVE_ID_RE.test(c)))].slice(0, 25)
    : [];
  return {
    id,
    title,
    link: safeHttpsUrl(raw.link),
    summary: str(raw.summary, MAX.summary) || '',
    author: str(raw.author, MAX.author),
    publishedAt: parseUtc(raw.published_at),
    cves,
  };
}

function normalizeFeed(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const id = str(raw.id, MAX.id);
  const label = str(raw.label, MAX.label);
  if (!id || !label) return null;
  const items = Array.isArray(raw.items) ? raw.items.map(normalizeItem).filter(Boolean) : [];
  return {
    id,
    label,
    category: str(raw.category, MAX.id) || 'threat-intel',
    status: STATUSES.has(raw.status) ? raw.status : 'unavailable',
    lastSuccessAt: parseUtc(raw.last_success_at),
    items,
  };
}

/** Returns { feeds: [...] } or null when the payload is unusable. */
export function normalizeThreatIntel(data) {
  if (!data || typeof data !== 'object' || !Array.isArray(data.feeds)) return null;
  return { feeds: data.feeds.map(normalizeFeed).filter(Boolean) };
}

/** Viewer-local date/time. timeZone/locale overridable for tests. */
export function formatLocal(date, { locale, timeZone } = {}) {
  if (!(date instanceof Date) || Number.isNaN(date.getTime())) return '';
  return date.toLocaleString(locale, {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', timeZoneName: 'short',
    ...(timeZone ? { timeZone } : {}),
  });
}

export function timeAgo(date, now = Date.now()) {
  if (!(date instanceof Date)) return '';
  const m = Math.floor((now - date.getTime()) / 60000);
  if (m < 1) return 'just now';
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}
