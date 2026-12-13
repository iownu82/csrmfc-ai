/**
 * BIS3 Defense — Cognito SDK sessionStorage Adapter (H-8)
 *
 * amazon-cognito-identity-js defaults to localStorage for token persistence.
 * localStorage tokens survive tab close + browser restart, giving any XSS
 * payload a persistent exfiltration target. sessionStorage is scoped to the
 * browsing tab: closing the tab wipes the storage, closing the browser wipes
 * the storage, and every tab gets its own isolated storage object.
 *
 * This adapter implements the Cognito SDK's ICognitoStorage interface
 * (getItem, setItem, removeItem, clear) backed by window.sessionStorage.
 * Pass this as the `Storage` option on CognitoUserPool to narrow the token
 * XSS exposure window from "permanent" to "current tab only".
 *
 * ── Why not full httpOnly cookies now? ──
 *   The complete migration (backend auth-login issuing httpOnly cookies,
 *   frontend stops seeing tokens at all) is the architecturally correct
 *   end state and will land under the VITE_USE_COOKIE_AUTH=1 feature flag.
 *   Until that flag flips on, this adapter is the maximum XSS reduction we
 *   can ship without touching the Cognito SRP/MFA/passkey flows that depend
 *   on the SDK having tokens in some JS-reachable storage.
 *
 * ── Trade-offs ──
 *   PRO  Tokens destroyed on tab close (session scope).
 *   PRO  Each tab is an isolated session — a user can be logged in as two
 *        different identities in two tabs without them sharing tokens.
 *   PRO  XSS exfiltration window: ~current tab lifetime, not forever.
 *   CON  Users must re-authenticate when they open the app in a new tab
 *        (or re-open the browser). Acceptable; federal workflows expect
 *        periodic re-auth. For higher-UX scenarios the httpOnly-cookie
 *        flow is the right end state.
 *   CON  "Remember me" style cross-tab persistence is not available.
 *        Intentional — we are a CUI-handling platform, not a consumer app.
 *
 * ── Fallback behavior ──
 *   If sessionStorage is unavailable (private browsing in Safari, a very
 *   locked-down browser extension), fall back to an in-memory Map scoped
 *   to this module. Tokens then live only until the page is navigated
 *   away or reloaded — strictest possible scope, still functional.
 *
 * Federal compliance:
 *   AC-12   Session Termination — tab close terminates the session
 *   IA-5    Authenticator Management — tokens have a short, well-defined
 *           lifetime by storage scope alone
 *   SC-23   Session Authenticity — isolated per-tab session identity
 *   SI-4    Information System Monitoring — narrowing the exfil window
 *           reduces the forensic needle-in-haystack for incident response
 */

// Sentinel namespace prefix so our keys are never confused with anything
// else writing to sessionStorage. The SDK ignores prefixes, we strip and
// re-apply transparently.
const NS = 'bis3.cognito:'

// Memory fallback when sessionStorage throws (Safari private mode, etc).
// This is a module-level Map, so it lives as long as the JS realm (until
// page navigation or hard reload).
const memoryFallback = new Map()

function sessionStorageUsable() {
  try {
    const probeKey = NS + '__probe__'
    window.sessionStorage.setItem(probeKey, '1')
    window.sessionStorage.removeItem(probeKey)
    return true
  } catch {
    return false
  }
}

let storageMode = null
function pickBackend() {
  if (storageMode) return storageMode
  storageMode = sessionStorageUsable() ? 'session' : 'memory'
  if (storageMode === 'memory' && typeof console !== 'undefined') {
    // Loud dev-facing warning — this fallback is correct, but someone
    // should know their browser is in private mode or sandboxed.
    console.warn(
      '[auth] sessionStorage unavailable; tokens held in-memory only. ' +
      'Session will not survive page reload.'
    )
  }
  return storageMode
}

/**
 * Cognito SDK ICognitoStorage implementation.
 *
 * The SDK calls these methods synchronously with arbitrary string keys and
 * string values. We prefix every key with NS for namespace hygiene so that
 * a page-level sessionStorage.clear() style operation from another feature
 * won't nuke the SDK's keys unless it's also namespaced-aware.
 */
export const SessionStorageAdapter = {
  setItem(key, value) {
    const k = NS + key
    if (pickBackend() === 'memory') {
      memoryFallback.set(k, String(value))
      return
    }
    try {
      window.sessionStorage.setItem(k, String(value))
    } catch {
      // Quota exceeded or disabled mid-session. Fall back to memory from
      // here on so we don't drop the token.
      storageMode = 'memory'
      memoryFallback.set(k, String(value))
    }
  },

  getItem(key) {
    const k = NS + key
    if (pickBackend() === 'memory') {
      return memoryFallback.get(k) ?? null
    }
    try {
      return window.sessionStorage.getItem(k)
    } catch {
      return memoryFallback.get(k) ?? null
    }
  },

  removeItem(key) {
    const k = NS + key
    memoryFallback.delete(k)
    if (pickBackend() === 'session') {
      try { window.sessionStorage.removeItem(k) } catch {}
    }
  },

  clear() {
    // Clear only OUR namespace, not everyone else's sessionStorage.
    memoryFallback.clear()
    if (pickBackend() === 'session') {
      try {
        const toRemove = []
        for (let i = 0; i < window.sessionStorage.length; i++) {
          const key = window.sessionStorage.key(i)
          if (key && key.startsWith(NS)) toRemove.push(key)
        }
        for (const k of toRemove) window.sessionStorage.removeItem(k)
      } catch {}
    }
  },
}

/**
 * One-shot migration helper: if any Cognito SDK keys are still sitting in
 * localStorage from a prior build, copy them into sessionStorage then wipe
 * them from localStorage. Call once at app startup, before anything reads
 * current-session state.
 *
 * Idempotent and safe: a user who never had localStorage tokens sees
 * nothing happen; a user upgrading from a pre-H-8 build gets their current
 * session carried forward without an unexpected logout.
 */
export function migrateLocalStorageToSession() {
  try {
    const toMigrate = []
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i)
      // Cognito SDK keys all start with 'CognitoIdentityServiceProvider.'
      if (key && key.startsWith('CognitoIdentityServiceProvider.')) {
        toMigrate.push(key)
      }
    }
    if (toMigrate.length === 0) return

    for (const key of toMigrate) {
      const value = window.localStorage.getItem(key)
      if (value != null) {
        SessionStorageAdapter.setItem(key, value)
      }
      window.localStorage.removeItem(key)
    }

    if (typeof console !== 'undefined') {
      import.meta.env.DEV && console.info(
        `[auth] Migrated ${toMigrate.length} Cognito token(s) from ` +
        `localStorage to sessionStorage (H-8). Tokens are now tab-scoped.`
      )
    }
  } catch {
    // Any failure: leave localStorage alone and continue. Correctness
    // first — a failed migration should never log the user out.
  }
}

export default SessionStorageAdapter
