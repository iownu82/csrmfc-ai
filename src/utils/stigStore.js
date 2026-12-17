// Shared STIG Evidence store using localStorage as cross-role event bus
// Allows SysAdmin submissions to appear in ISSO/ISSM review and vice versa

// Demo fixtures: aliased to an empty stub in production builds (vite.config.js).
import { DEMO_STIG_SUBMISSIONS } from '../demo/stigEvidenceFixtures.js';

const STORE_KEY = 'rr_stig_evidence_v1';

// Seed data exists only in demo builds; production starts empty.
const DEFAULT_SUBMISSIONS = DEMO_STIG_SUBMISSIONS;

export function loadSubmissions() {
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

export function generateId() {
  const current = loadSubmissions();
  return 'SE-' + String(current.length + 1).padStart(3, '0');
}