// Unit tests for the one-time STIG seed-record cleanup.
// Run: npm test   (Node built-in test runner, no extra dependencies)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cleanupSeedRecords, isSeedRecord, STIG_STORE_KEY, CLEANUP_FLAG_KEY }
  from '../src/utils/stigSeedCleanup.js';
// Exactly the records pre-PR#5 production builds wrote to localStorage
// (verified byte-identical to stigStore.js DEFAULT_SUBMISSIONS at 6791844^).
import { DEMO_STIG_SUBMISSIONS as SEEDS } from '../src/demo/stigEvidenceFixtures.js';

class MemStorage {
  constructor(init = {}) { this.m = new Map(Object.entries(init)); this.writes = 0; }
  getItem(k) { return this.m.has(k) ? this.m.get(k) : null; }
  setItem(k, v) { this.writes++; this.m.set(k, String(v)); }
  removeItem(k) { this.m.delete(k); }
}
const clone = o => JSON.parse(JSON.stringify(o));
const store = list => new MemStorage({ [STIG_STORE_KEY]: JSON.stringify(list) });
const read = s => JSON.parse(s.getItem(STIG_STORE_KEY));

// A genuine submission as STIGEvidence.submit() creates it (always has preview).
const realRecord = (over = {}) => ({
  id:'SE-004', ruleId:'V-253263', vulnId:'V-253263', title:'Audit policy must capture logon events',
  cat:'CAT II', family:'Windows Server 2022', notes:'auditpol /set /subcategory:"Logon" /success:enable',
  status:'pending', submittedBy:'R. Alvarez', submittedAt:'2026-05-02 10:11',
  preview:'data:image/png;base64,iVBORw0KGgo=', ...over,
});

test('fixture sanity: exactly the three seed records', () => {
  assert.deepEqual(SEEDS.map(s => s.id), ['SE-001','SE-002','SE-003']);
});

test('removes the three seed records', () => {
  const s = store(clone(SEEDS));
  const res = cleanupSeedRecords(s);
  assert.deepEqual(res, { ran:true, removed:3 });
  assert.deepEqual(read(s), []);
  assert.equal(s.getItem(CLEANUP_FLAG_KEY), 'true');
});

test('removes seeds even after a reviewer approved/rejected them', () => {
  const seeds = clone(SEEDS);
  seeds[1] = { ...seeds[1], status:'approved', approvedBy:'ISSM', approvedAt:'2026-06-01 09:00' };
  seeds[2] = { ...seeds[2], status:'rejected', rejectedBy:'ISSO', rejectionReason:'blurry' };
  const s = store(seeds);
  assert.equal(cleanupSeedRecords(s).removed, 3);
  assert.deepEqual(read(s), []);
});

test('keeps a record with a real-looking submitter and the SAME creation date as a seed', () => {
  const sameDate = realRecord({ id:'SE-005', submittedBy:'J. Martin (SysAdmin)', submittedAt:SEEDS[1].submittedAt });
  const s = store([...clone(SEEDS), sameDate]);
  cleanupSeedRecords(s);
  assert.deepEqual(read(s), [sameDate]);
});

test('keeps a real user who has the seed submitter name, date, rule and id', () => {
  // Worst case: every clear-text identifier collides; it still has a screenshot
  // preview and its own notes, so it is real evidence.
  const twin = realRecord({ id:SEEDS[1].id, ruleId:SEEDS[1].ruleId, title:SEEDS[1].title,
    submittedBy:SEEDS[1].submittedBy, submittedAt:SEEDS[1].submittedAt });
  const s = store([twin]);
  assert.equal(cleanupSeedRecords(s).removed, 0);
  assert.deepEqual(read(s), [twin]);
  // Same again without preview but with different notes: still kept.
  const { preview, ...noPreview } = twin;
  assert.equal(isSeedRecord({ ...noPreview, hasScreenshot:true }), false);
});

test('keeps a real user record already in storage, alongside removed seeds, order preserved', () => {
  const a = realRecord();
  const b = realRecord({ id:'SE-006', status:'approved', approvedBy:'ISSM' });
  const s = store([a, ...clone(SEEDS), b]);
  assert.equal(cleanupSeedRecords(s).removed, 3);
  assert.deepEqual(read(s), [a, b]);
});

test('running the cleanup twice is a no-op (idempotent)', () => {
  const a = realRecord();
  const s = store([a, ...clone(SEEDS)]);
  cleanupSeedRecords(s);
  const after1 = s.getItem(STIG_STORE_KEY);
  const writes1 = s.writes;
  assert.deepEqual(cleanupSeedRecords(s), { ran:false, removed:0 });
  assert.equal(s.getItem(STIG_STORE_KEY), after1);
  assert.equal(s.writes, writes1, 'second run must not write to storage');
  // Even if the flag were lost, re-running on cleaned data changes nothing.
  s.removeItem(CLEANUP_FLAG_KEY);
  assert.equal(cleanupSeedRecords(s).removed, 0);
  assert.equal(s.getItem(STIG_STORE_KEY), after1);
});

test('flag set and store not created when browser never had STIG data', () => {
  const s = new MemStorage();
  assert.deepEqual(cleanupSeedRecords(s), { ran:true, removed:0 });
  assert.equal(s.getItem(STIG_STORE_KEY), null);
  assert.equal(s.getItem(CLEANUP_FLAG_KEY), 'true');
});

test('does not rewrite storage when there is nothing to remove', () => {
  const s = store([realRecord()]);
  const before = s.getItem(STIG_STORE_KEY);
  cleanupSeedRecords(s);
  assert.equal(s.getItem(STIG_STORE_KEY), before);
  assert.equal(s.writes, 1); // only the flag
});

test('malformed or unexpected storage is left untouched and not flagged', () => {
  for (const raw of ['{not json', '{"a":1}']) {
    const s = new MemStorage({ [STIG_STORE_KEY]: raw });
    assert.equal(cleanupSeedRecords(s).ran, false);
    assert.equal(s.getItem(STIG_STORE_KEY), raw);
    assert.equal(s.getItem(CLEANUP_FLAG_KEY), null);
  }
});

test('stigStore (production build) runs the cleanup on load, and generateId never reuses an id', async () => {
  const ls = store([...clone(SEEDS), realRecord({ id:'SE-004' }), realRecord({ id:'SE-005' }), realRecord({ id:'SE-006' })]);
  globalThis.localStorage = ls;
  globalThis.window = { dispatchEvent() {} };
  globalThis.StorageEvent = class { constructor(t, i) { Object.assign(this, i, { type:t }); } };
  const { loadSubmissions, generateId } = await import('../src/utils/stigStore.js');
  assert.deepEqual(loadSubmissions().map(r => r.id), ['SE-004','SE-005','SE-006']);
  assert.equal(ls.getItem(CLEANUP_FLAG_KEY), 'true');
  // Old length+1 rule would return SE-004 here (a duplicate).
  assert.equal(generateId(), 'SE-007');
});
