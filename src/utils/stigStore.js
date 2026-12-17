// Shared STIG Evidence store using localStorage as cross-role event bus
// Allows SysAdmin submissions to appear in ISSO/ISSM review and vice versa

// Demo fixtures: aliased to an empty stub in production builds (vite.config.js).
import { DEMO_STIG_SUBMISSIONS } from '../demo/stigEvidenceFixtures.js';
import { DEMO_MODE_ENABLED } from '../env.js';
import { cleanupSeedRecords } from './stigSeedCleanup.js';

const STORE_KEY = 'rr_stig_evidence_v1';

// Seed data exists only in demo builds; production starts empty.
const DEFAULT_SUBMISSIONS = DEMO_STIG_SUBMISSIONS;

// Production only: remove fabricated seed records written by builds before
// PR #5 (once per browser). Demo builds keep their intended demo seed.
let cleanupChecked = false;
function runSeedCleanupOnce() {
  if (cleanupChecked || DEMO_MODE_ENABLED) return;
  cleanupChecked = true;
  try { cleanupSeedRecords(localStorage); } catch(e) {}
}

export function loadSubmissions() {
  runSeedCleanupOnce();
  try {
    const raw = localStorage.getItem(STORE_KEY);
    if (raw) return JSON.parse(raw);
  } catch(e) {}
  // First load: seed (demo builds only; empty in production)
  saveSubmissions(DEFAULT_SUBMISSIONS);
  return [...DEFAULT_SUBMISSIONS];
}

export function saveSubmissions(submissions) {
  try {
    localStorage.setItem(STORE_KEY, JSON.stringify(submissions));
    // Dispatch storage event so other components update
    window.dispatchEvent(new StorageEvent('storage', { key: STORE_KEY }));
  } catch(e) {}
}

export function addSubmission(sub) {
  const current = loadSubmissions();
  const updated = [sub, ...current];
  saveSubmissions(updated);
  return updated;
}

export function updateSubmission(id, changes) {
  const current = loadSubmissions();
  const updated = current.map(s => s.id === id ? { ...s, ...changes } : s);
  saveSubmissions(updated);
  return updated;
}

// Next id = highest existing SE-number + 1. (Was length + 1, which collides
// once records are removed, e.g. by the seed cleanup.)
export function generateId() {
  const current = loadSubmissions();
  const max = current.reduce((m, s) => {
    const n = /^SE-(\d+)$/.exec(s?.id || '');
    return n ? Math.max(m, parseInt(n[1], 10)) : m;
  }, 0);
  return 'SE-' + String(max + 1).padStart(3, '0');
}