// Unit tests for src/utils/threatIntel.js (GET /feeds/threat-intel normalizer).
// Synthetic data only: no real articles are stored in the repo.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeThreatIntel, safeHttpsUrl, parseUtc, nvdUrl, formatLocal, timeAgo, CVE_ID_RE,
} from '../src/utils/threatIntel.js';

const item = (over = {}) => ({
  id: 'a1', title: 'Story', link: 'https://example.test/s', summary: 'Plain text',
  author: 'Desk', published_at: '2026-12-16T17:11:00Z', cves: ['CVE-2026-140097'], ...over,
});
const payload = (items, over = {}) => ({
  generated_at: '2026-12-17T00:00:00Z',
  feeds: [{ id: 'thehackernews', label: 'The Hacker News', category: 'threat-intel',
            status: 'ok', last_success_at: '2026-12-17T00:00:00Z', items, ...over }],
});

test('normalizes a well-formed payload', () => {
  const { feeds: [f] } = normalizeThreatIntel(payload([item()]));
  assert.equal(f.status, 'ok');
  assert.equal(f.items.length, 1);
  const it = f.items[0];
  assert.equal(it.title, 'Story');
  assert.equal(it.link, 'https://example.test/s');
  assert.deepEqual(it.cves, ['CVE-2026-140097']);
  assert.equal(it.publishedAt.toISOString(), '2026-12-16T17:11:00.000Z');
});

test('UTC timestamps are parsed as UTC instants', () => {
  assert.equal(parseUtc('2026-12-16T17:11:00Z').getTime(), Date.UTC(2026, 11, 16, 17, 11, 0));
  assert.equal(parseUtc('2026-12-16T17:11:00+05:30'), null);   // API contract is Z only
  assert.equal(parseUtc('Wed, 16 Dec 2026'), null);
  assert.equal(parseUtc(12345), null);
});

test('displays in the viewer time zone', () => {
  const d = parseUtc('2026-12-16T17:11:00Z');
  assert.match(formatLocal(d, { locale: 'en-US', timeZone: 'America/New_York' }), /Dec 16, 2026.*12:11\s?PM.*EST/);
  assert.match(formatLocal(d, { locale: 'en-US', timeZone: 'Asia/Kolkata' }), /Dec 16, 2026.*10:41\s?PM/);
  assert.match(formatLocal(d, { locale: 'en-US', timeZone: 'UTC' }), /05:11\s?PM.*UTC/);
  assert.equal(formatLocal(null), '');
});

test('only https links survive', () => {
  for (const bad of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,x',
                     'http://example.test/', '//evil.test/x', 'vbscript:x', '', null, 42]) {
    assert.equal(safeHttpsUrl(bad), null, String(bad));
  }
  const { feeds: [f] } = normalizeThreatIntel(payload([item({ link: 'javascript:alert(1)' })]));
  assert.equal(f.items[0].link, null);
});

test('non-string or markup-bearing fields stay inert text', () => {
  const { feeds: [f] } = normalizeThreatIntel(payload([
    item({ id: 'x', title: '<img src=x onerror=alert(1)>', summary: { html: '<b>' }, author: ['a'] }),
  ]));
  const it = f.items[0];
  // The string is kept verbatim as TEXT (React escapes it); objects/arrays are dropped.
  assert.equal(it.title, '<img src=x onerror=alert(1)>');
  assert.equal(it.summary, '');
  assert.equal(it.author, null);
});

test('CVE ids are re-validated', () => {
  const { feeds: [f] } = normalizeThreatIntel(payload([
    item({ cves: ['CVE-2026-140097', 'CVE-2026-140097', 'cve-2025-1', '<script>', 'CVE-1999-0001', 7] }),
  ]));
  assert.deepEqual(f.items[0].cves, ['CVE-2026-140097']);
  assert.ok(CVE_ID_RE.test('CVE-2024-21413'));
  assert.equal(nvdUrl('CVE-2026-140097'), 'https://nvd.nist.gov/vuln/detail/CVE-2026-140097');
  assert.equal(nvdUrl('CVE-2026-1"><x'), null);
});

test('unknown status and broken payloads degrade to unavailable / null', () => {
  const { feeds: [f] } = normalizeThreatIntel(payload([], { status: 'pwned' }));
  assert.equal(f.status, 'unavailable');
  for (const bad of [null, 'x', {}, { feeds: 'nope' }, []]) {
    assert.equal(normalizeThreatIntel(bad), null);
  }
  const r = normalizeThreatIntel({ feeds: [null, { id: 'no-label' }, { label: 'no-id' }] });
  assert.deepEqual(r.feeds, []);
});

test('items without id or title are dropped', () => {
  const { feeds: [f] } = normalizeThreatIntel(payload([item({ id: '' }), item({ title: null }), item()]));
  assert.equal(f.items.length, 1);
});

test('timeAgo', () => {
  const now = Date.UTC(2026, 11, 17, 12, 0, 0);
  assert.equal(timeAgo(new Date(now - 30_000), now), 'just now');
  assert.equal(timeAgo(new Date(now - 5 * 60_000), now), '5m ago');
  assert.equal(timeAgo(new Date(now - 3 * 3600_000), now), '3h ago');
  assert.equal(timeAgo(new Date(now - 2 * 86400_000), now), '2d ago');
});
