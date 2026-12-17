/**
 * CSRMFC AI — One-time cleanup of fabricated STIG evidence seed records
 *
 * Before PR #5, stigStore.loadSubmissions() wrote three fictional SysAdmin
 * evidence submissions (SE-001 pre-approved, SE-002, SE-003) into
 * localStorage 'rr_stig_evidence_v1' on first load in PRODUCTION builds.
 * They persisted as real-looking STIG evidence. This removes exactly those
 * three records from browsers that already have them, once per browser.
 *
 * Matching is deliberately strict. A record is removed only if ALL of these hold:
 *   - id, ruleId and submittedAt equal one seed record's values
 *   - it has the seed-only `hasScreenshot` field with the seed's value
 *   - it has NO `preview` image (every real submission requires one; see
 *     STIGEvidence.submit())
 *   - a fingerprint of title + submittedBy + notes equals the seed's
 * Status / approval fields are ignored: a seed that a user later approved or
 * rejected is still fabricated evidence.
 *
 * The text fields are compared as hashes, not plain text, so the seed
 * submitter names stay out of the production bundle (deploy-frontend guard).
 *
 * NIST SP 800-53: SI-7 (integrity), AU-10, CM-6
 */

export const STIG_STORE_KEY = 'rr_stig_evidence_v1';
export const CLEANUP_FLAG_KEY = 'stig_fake_records_cleaned_v1';

const SEED_FINGERPRINTS = [
  { id:'SE-001', ruleId:'V-220706', submittedAt:'2026-04-08 14:32', hasScreenshot:false, fp:'b10c2e09b4629' },
  { id:'SE-002', ruleId:'V-254239', submittedAt:'2026-04-09 08:14', hasScreenshot:true,  fp:'c1d1f327f62ad' },
  { id:'SE-003', ruleId:'V-254315', submittedAt:'2026-04-09 09:18', hasScreenshot:true,  fp:'1a30c99dc9eac' },
];

// cyrb53: small synchronous non-cryptographic 53-bit string hash. It is only
// one condition alongside exact id/ruleId/timestamp/shape matches.
function cyrb53(str, seed = 0) {
  let h1 = 0xdeadbeef ^ seed, h2 = 0x41c6ce57 ^ seed;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507);
  h1 ^= Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507);
  h2 ^= Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
}

export function isSeedRecord(r) {
  if (!r || typeof r !== 'object') return false;
  if (Object.prototype.hasOwnProperty.call(r, 'preview')) return false;
  const seed = SEED_FINGERPRINTS.find(s => s.id === r.id);
  if (!seed) return false;
  if (r.ruleId !== seed.ruleId || r.submittedAt !== seed.submittedAt) return false;
  if (r.hasScreenshot !== seed.hasScreenshot) return false;
  if ([r.title, r.submittedBy, r.notes].some(v => typeof v !== 'string')) return false;
  return cyrb53([r.title, r.submittedBy, r.notes].join('\u0000')) === seed.fp;
}

/**
 * Run the cleanup once against a Storage-like object (getItem/setItem).
 * Returns { ran, removed }. Never throws.
 */
export function cleanupSeedRecords(storage) {
  try {
    if (storage.getItem(CLEANUP_FLAG_KEY) === 'true') return { ran:false, removed:0 };
    const raw = storage.getItem(STIG_STORE_KEY);
    if (raw != null) {
      const list = JSON.parse(raw);           // malformed JSON: throw, leave untouched, retry next load
      if (!Array.isArray(list)) return { ran:false, removed:0 };
      const kept = list.filter(r => !isSeedRecord(r));
      if (kept.length !== list.length) storage.setItem(STIG_STORE_KEY, JSON.stringify(kept));
      storage.setItem(CLEANUP_FLAG_KEY, 'true');
      return { ran:true, removed:list.length - kept.length };
    }
    storage.setItem(CLEANUP_FLAG_KEY, 'true');
    return { ran:true, removed:0 };
  } catch {
    return { ran:false, removed:0 };
  }
}
