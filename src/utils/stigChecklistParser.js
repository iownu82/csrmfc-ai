/**
 * DISA STIG checklist parser for the Network Scanner module.
 *
 *   .ckl   STIG Viewer 2.x  — XML  (<CHECKLIST><ASSET/><STIGS><iSTIG>…)
 *   .cklb  STIG Viewer 3.x  — JSON ({ target_data, stigs:[{ rules:[…] }] })
 *
 * Runs client-side only; nothing is uploaded.
 *
 * Hardening (SI-10):
 *   - Size cap before parsing (MAX_CKL_BYTES).
 *   - XML: any DOCTYPE / ENTITY declaration is refused (XXE / entity expansion).
 *     STIG Viewer never emits a DTD.
 *   - Root/shape validated; rule count capped.
 *   - All free-text fields are length-capped; React escapes on render.
 */

export const MAX_CKL_BYTES = 25 * 1024 * 1024; // 25 MB (multi-STIG checklists get large)
export const MAX_RULES = 20000;
const MAX_TEXT = 4000;

export class ChecklistParseError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ChecklistParseError';
  }
}

const SEVERITY_TO_CAT = { high: 'I', medium: 'II', low: 'III' };

const cap = (v, n = MAX_TEXT) => {
  const s = v == null ? '' : String(v).trim();
  return s.length > n ? s.slice(0, n) + '…' : s;
};

/** Normalize CKL ("NotAFinding") and CKLB ("not_a_finding") status values. */
export function normalizeStatus(raw) {
  const k = String(raw || '').toLowerCase().replace(/[^a-z]/g, '');
  if (k === 'open') return 'open';
  if (k === 'notafinding') return 'not_a_finding';
  if (k === 'notapplicable') return 'not_applicable';
  return 'not_reviewed';
}

function toCat(severity, override) {
  const o = String(override || '').toLowerCase().trim();
  if (SEVERITY_TO_CAT[o]) return SEVERITY_TO_CAT[o];
  return SEVERITY_TO_CAT[String(severity || '').toLowerCase().trim()] || 'II';
}

function summarize(rules) {
  const counts = { open: 0, not_a_finding: 0, not_applicable: 0, not_reviewed: 0 };
  for (const r of rules) counts[r.status]++;
  return counts;
}

// ── CKL (XML) ──────────────────────────────────────────────────────────────
function childText(el, tag) {
  const c = el?.getElementsByTagName(tag)[0];
  return c ? (c.textContent || '') : '';
}

function parseCkl(text, Impl) {
  if (/<!DOCTYPE/i.test(text) || /<!ENTITY/i.test(text)) {
    throw new ChecklistParseError('Checklist contains a DTD or entity declaration. Refusing to parse.');
  }
  const doc = new Impl().parseFromString(text, 'application/xml');
  if (doc.getElementsByTagName('parsererror').length > 0) {
    throw new ChecklistParseError('Checklist is not well-formed XML.');
  }
  const root = doc.documentElement;
  if (!root || root.nodeName !== 'CHECKLIST') {
    throw new ChecklistParseError('Not a STIG Viewer .ckl file (expected <CHECKLIST> root).');
  }

  const asset = root.getElementsByTagName('ASSET')[0];
  const target = {
    hostName: cap(childText(asset, 'HOST_NAME'), 255),
    ip: cap(childText(asset, 'HOST_IP'), 64),
    mac: cap(childText(asset, 'HOST_MAC'), 64),
    fqdn: cap(childText(asset, 'HOST_FQDN'), 255),
  };

  const stigs = [];
  let total = 0;
  for (const istig of Array.from(root.getElementsByTagName('iSTIG'))) {
    const info = {};
    for (const si of Array.from(istig.getElementsByTagName('SI_DATA'))) {
      info[childText(si, 'SID_NAME')] = childText(si, 'SID_DATA');
    }
    const rules = [];
    for (const v of Array.from(istig.getElementsByTagName('VULN'))) {
      if (total >= MAX_RULES) break;
      const attrs = {};
      const ccis = [];
      for (const sd of Array.from(v.getElementsByTagName('STIG_DATA'))) {
        const name = childText(sd, 'VULN_ATTRIBUTE');
        const data = childText(sd, 'ATTRIBUTE_DATA');
        if (name === 'CCI_REF') { if (data) ccis.push(data.trim()); }
        else if (!(name in attrs)) attrs[name] = data;
      }
      const vulnId = cap(attrs.Vuln_Num, 32);
      if (!vulnId) continue;
      rules.push({
        vulnId,
        ruleId: cap(attrs.Rule_ID, 64),
        ruleVersion: cap(attrs.Rule_Ver, 64),
        title: cap(attrs.Rule_Title, 500),
        cat: toCat(attrs.Severity, childText(v, 'SEVERITY_OVERRIDE')),
        status: normalizeStatus(childText(v, 'STATUS')),
        findingDetails: cap(childText(v, 'FINDING_DETAILS')),
        comments: cap(childText(v, 'COMMENTS')),
        fixText: cap(attrs.Fix_Text),
        ccis: ccis.slice(0, 50).map(c => cap(c, 32)),
      });
      total++;
    }
    stigs.push({
      title: cap(info.title || info.stigid || 'Unknown STIG', 255),
      stigId: cap(info.stigid, 128),
      version: cap(info.version, 32),
      release: cap(info.releaseinfo, 255),
      rules,
      counts: summarize(rules),
    });
  }
  return { format: 'ckl', target, stigs, truncated: total >= MAX_RULES };
}

// ── CKLB (JSON) ────────────────────────────────────────────────────────────
function parseCklb(text) {
  let data;
  try { data = JSON.parse(text); }
  catch { throw new ChecklistParseError('Checklist is not valid JSON.'); }
  if (!data || typeof data !== 'object' || !Array.isArray(data.stigs)) {
    throw new ChecklistParseError('Not a STIG Viewer .cklb file (expected a "stigs" array).');
  }
  const td = data.target_data && typeof data.target_data === 'object' ? data.target_data : {};
  const target = {
    hostName: cap(td.host_name, 255),
    ip: cap(td.ip_address, 64),
    mac: cap(td.mac_address, 64),
    fqdn: cap(td.fqdn, 255),
  };

  const stigs = [];
  let total = 0;
  for (const s of data.stigs) {
    if (!s || typeof s !== 'object') continue;
    const rules = [];
    for (const r of Array.isArray(s.rules) ? s.rules : []) {
      if (total >= MAX_RULES) break;
      if (!r || typeof r !== 'object') continue;
      const vulnId = cap(r.group_id, 32);
      if (!vulnId) continue;
      const ov = r.overrides && typeof r.overrides === 'object' ? r.overrides.severity : null;
      const override = ov && typeof ov === 'object' ? ov.severity : ov;
      rules.push({
        vulnId,
        ruleId: cap(r.rule_id, 64),
        ruleVersion: cap(r.rule_version, 64),
        title: cap(r.rule_title, 500),
        cat: toCat(r.severity, override),
        status: normalizeStatus(r.status),
        findingDetails: cap(r.finding_details),
        comments: cap(r.comments),
        fixText: cap(r.fix_text),
        ccis: (Array.isArray(r.ccis) ? r.ccis : []).filter(c => typeof c === 'string').slice(0, 50).map(c => cap(c, 32)),
      });
      total++;
    }
    stigs.push({
      title: cap(s.display_name || s.stig_name || s.stig_id || 'Unknown STIG', 255),
      stigId: cap(s.stig_id, 128),
      version: cap(s.version, 32),
      release: cap(s.release_info, 255),
      rules,
      counts: summarize(rules),
    });
  }
  return { format: 'cklb', target, stigs, truncated: total >= MAX_RULES };
}

/**
 * @param {string} text
 * @param {{ DOMParserImpl?: typeof DOMParser }} [opts]
 */
export function parseChecklist(text, opts = {}) {
  if (typeof text !== 'string' || text.trim().length === 0) {
    throw new ChecklistParseError('File is empty.');
  }
  if (text.length > MAX_CKL_BYTES) {
    throw new ChecklistParseError(`File exceeds ${MAX_CKL_BYTES / 1024 / 1024} MB limit.`);
  }
  const body = text.replace(/^\uFEFF/, '').trimStart();
  let parsed;
  if (body.startsWith('{')) {
    parsed = parseCklb(body);
  } else if (body.startsWith('<')) {
    const Impl = opts.DOMParserImpl || globalThis.DOMParser;
    if (!Impl) throw new ChecklistParseError('No XML parser available in this environment.');
    parsed = parseCkl(body, Impl);
  } else {
    throw new ChecklistParseError('Unrecognized file. Expected a STIG Viewer .ckl or .cklb checklist.');
  }
  if (!parsed.stigs.some(s => s.rules.length)) {
    throw new ChecklistParseError('Checklist contains no STIG rules.');
  }
  return parsed;
}
