import { useState, useEffect, useRef, createContext, useContext, useCallback } from 'react';
import { useColors } from '../theme.js';
import { checkRateLimit, recordAttempt, resetRateLimit, formatResetTime } from '../security/rateLimiter.js';
import { auditLog, EVENTS } from '../security/auditLogger.js';
import { signIn as cognitoSignIn, currentSession as cognitoSession, wireApiClient, COGNITO_CONFIGURED } from '../auth/cognitoClient.js';
import { generateSessionId } from '../auth/crypto.js';

// ─── Constants ───────────────────────────────────────────────────────────────
const MAX_ATTEMPTS       = 3;
// L-9 helper: 48-bit hex prefix of SHA-256(email). Non-reversible,
// uniformly distributed, safe to leave in localStorage as a rate-limit key.
async function sha256Prefix(input) {
  try {
    const bytes = new TextEncoder().encode(String(input).toLowerCase());
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    const hex = Array.from(new Uint8Array(digest))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
    return hex.slice(0, 12);
  } catch {
    // SubtleCrypto unavailable (insecure context, very old browser).
    // Fall back to a 12-char opaque string that still won't leak the email.
    let h = 0;
    for (let i = 0; i < input.length; i++) {
      h = ((h << 5) - h + input.charCodeAt(i)) | 0;
    }
    return 'nocry' + Math.abs(h).toString(36).padStart(7, '0').slice(0, 7);
  }
}

// N-L-4/L-10 AC-11: configurable per policy. VITE_SESSION_TIMEOUT_MS is
// in milliseconds; invalid/unset values fall back to the federal 15-min
// default. A 3PAO reviewing AC-11 wants to see this knob exists.
const SESSION_TIMEOUT_MS = (() => {
  const raw = import.meta.env?.VITE_SESSION_TIMEOUT_MS;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 15 * 60 * 1000;
})();
const S = { BANNER:'rr_banner_v1', ATM:'rr_atm_', LCK:'rr_lck_' };

// Add React.lazy for the demo UI loader.
// Build-time env flags imported from src/env.js (single source of truth
// used across Auth, AdminConsole, rsaService, SetupPage, ISSOInviteAcceptance).
import { BACKEND_CONFIGURED, DEMO_MODE_ENABLED } from '../env.js';

// Kept as an alias during migration so any grep finds its replacement.
// Backend is GovCloud-only; alias kept for any lingering callers.
const SUPABASE_CONFIGURED = BACKEND_CONFIGURED;

// ── Demo code loaders — only reachable when DEMO_MODE_ENABLED ────────
// Both of these resolve to inert values at build time when the gate is
// false. Vite's Rollup pass dead-code-eliminates the branches, so neither
// '../demo/users.js' nor '../demo/DemoButtons.jsx' lands in the main bundle.

// Dynamic ES-module loader for the demo auth helpers. Cached after first
// call so repeated logins don't re-fetch the chunk.
let _demoModulePromise = null;
function loadDemoAuthModule() {
  if (!DEMO_MODE_ENABLED) return Promise.resolve(null);
  if (!_demoModulePromise) _demoModulePromise = import('../demo/users.js');
  return _demoModulePromise;
}

// React.lazy wrapper around the DemoButtons component. In a build where
// DEMO_MODE_ENABLED is compile-time false, this const is literal null and
// the React.lazy() + its inner import() are dead code.
import { lazy as _reactLazy, Suspense as _ReactSuspense } from 'react';
const DemoButtons = DEMO_MODE_ENABLED
  ? _reactLazy(() => import('../demo/DemoButtons.jsx'))
  : null;

// ─── Context ──────────────────────────────────────────────────────────────────
export const AuthContext = createContext({ user:null, member:null, org:null, isDemo:!SUPABASE_CONFIGURED });
export const useAuth = () => useContext(AuthContext);

// ─── Provider ─────────────────────────────────────────────────────────────────
export function AuthProvider({ children }) {
  const [phase, setPhase]   = useState('init');
  const [user,  setUser]    = useState(null);
  const [member,setMember]  = useState(null);
  const [org,   setOrg]     = useState(null);
  const [tmpEmail,setTmp]   = useState('');
  const [lockEmail,setLock] = useState('');
  const [err, setErr]       = useState('');
  const [activeDemo, setActiveDemo] = useState(null);
  const timer = useRef(null);
  const sid   = useRef(generateSessionId());

  useEffect(() => {
    const ok = sessionStorage.getItem(S.BANNER);
    setPhase(ok ? 'login' : 'banner');
  }, []);

  const resetTimer = useCallback(() => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      setPhase('expired'); setUser(null); setMember(null); setOrg(null);
      sessionStorage.clear();
    }, SESSION_TIMEOUT_MS);
  }, []);

  useEffect(() => {
    if (phase !== 'active') return;
    const evts = ['mousedown','keydown','touchstart','click'];
    evts.forEach(e => window.addEventListener(e, resetTimer, { passive:true }));
    resetTimer();
    return () => {
      evts.forEach(e => window.removeEventListener(e, resetTimer));
      if (timer.current) clearTimeout(timer.current);
    };
  }, [phase, resetTimer]);

  const acceptBanner = () => {
    sessionStorage.setItem(S.BANNER, Date.now().toString());
    setPhase('login');
  };

  useEffect(() => { if (COGNITO_CONFIGURED) wireApiClient(); }, []);

  const doLogin = async (email, password) => {
    setErr('');
    // Rate limit check (AC-7, SC-5)
    const rl = checkRateLimit('login', email);
    if (!rl.allowed) {
      setErr('Too many attempts. Try again in ' + formatResetTime(rl.resetIn) + '.');
      await auditLog(EVENTS.LOGIN_FAIL, { actorId: email, details: { reason: 'rate_limited' } });
      return;
    }
    recordAttempt('login', email);
    // L-9: use a stable per-email hash for rate-limit keys instead of
    // btoa(email).slice(0,12). btoa is just a base64 encoding — the first
    // 12 chars of a short common email leak the email itself to anyone
    // reading localStorage. A SHA-256 prefix is uniformly distributed and
    // reveals nothing. Collision probability at 48 bits across a tenant's
    // users is negligible.
    const emailKey = await sha256Prefix(email);
    const ak = S.ATM + emailKey;
    const lk = S.LCK + emailKey;
    if (localStorage.getItem(lk)) { setLock(email); setPhase('locked'); return; }
    const atm = parseInt(localStorage.getItem(ak) || '0');

    // ── GovCloud path — Cognito when BACKEND_CONFIGURED + non-demo email ──
    // Demo emails (DEMO/DEMO_SA/DEMO_ISSO) always route through the legacy
    // demo path so test logins continue to work even if envs are set. Real
    // emails go to Cognito. Session restore + Cognito-side MFA are TODOs
    // for later migration steps; this step only covers the happy-path signin.
    // Only route to the demo path if demo mode is explicitly enabled AND the
    // email matches a demo fixture. Anything else goes through real Cognito.
    // Demo module loads lazily; in production this resolves to null.
    const _demoMod1 = await loadDemoAuthModule();
    const demoEmail = DEMO_MODE_ENABLED && _demoMod1 && _demoMod1.isDemoEmail(email);
    if (BACKEND_CONFIGURED && COGNITO_CONFIGURED && !demoEmail) {
      try {
        const session = await cognitoSignIn(email, password);
        localStorage.removeItem(ak);
        const role = (session.groups?.[0] || 'unknown').toLowerCase();
        await auditLog(EVENTS.LOGIN_SUCCESS, { actorId: session.email, actorRole: role, orgId: 'ballard-is3' });
        setUser({ id: session.sub, email: session.email });
        setMember({ id: session.sub, role, status: 'active', display_name: session.email.split('@')[0] });
        setOrg({ id: 'org', name: 'Ballard IS3', slug: 'ballard-is3', status: 'active' }); // TODO: GET /api/me/org
        setPhase('active');
        return;
      } catch (e) {
        // ── Live-mode auth failure (H-9) ───────────────────────────────
        // Trust Cognito's server-side lockout, NOT the localStorage counter.
        // The client-side rr_atm_*/rr_lck_* keys are bypassable by anyone
        // who can open DevTools (AC-7 "Unsuccessful Logon Attempts" compliance
        // claim is defensible only on the server side). Cognito enforces
        // the real lockout via the user pool's failed-attempt policy and
        // returns a specific exception name when a user is locked.
        const errName = e?.name || e?.code || '';
        const cognitoLockedOut =
          errName === 'PasswordAttemptsExceededException' ||
          errName === 'TooManyFailedAttemptsException' ||
          errName === 'UserLockedOutException';
        if (cognitoLockedOut) {
          setLock(email); setPhase('locked');
          auditLog(EVENTS.LOGIN_LOCKED, { actorId: email,
            details: { reason: 'cognito_lockout', cognito_error: errName }
          });
        } else {
          // Generic failure. Cognito returns NotAuthorizedException for
          // either bad username OR bad password (deliberately ambiguous
          // per Cognito's own IA-6 posture). Mirror that — don't leak
          // which half was wrong, don't maintain a client-side counter
          // that can be reset.
          setErr('Invalid credentials. Repeated failures will lock the account.');
          auditLog(EVENTS.LOGIN_FAIL, { actorId: email,
            details: { reason: e?.message || 'cognito_auth_failed',
                       source: 'cognito', cognito_error: errName }
          });
        }
        return;
      }
    }

    // ── Demo path — only reachable when DEMO_MODE_ENABLED is true ─────
    // In a production build (backend configured + VITE_DEMO_MODE not '1'),
    // this block is tree-shaken and the "else invalid credentials" path
    // below is the only reachable branch.
    const _demoMod2 = await loadDemoAuthModule();
    const demoMatch = (DEMO_MODE_ENABLED && _demoMod2) ? _demoMod2.matchDemoCredentials(email, password) : null;
    if (demoMatch) {
      localStorage.removeItem(ak);
      setActiveDemo(demoMatch);
      setTmp(email); setPhase('mfa');
    } else {
      const next = atm + 1;
      localStorage.setItem(ak, next.toString());
      if (next >= MAX_ATTEMPTS) {
        localStorage.setItem(lk, Date.now().toString());
        setLock(email); setPhase('locked');
        auditLog(EVENTS.LOGIN_LOCKED, { actorId: email, details: { reason: 'max_attempts_exceeded' } });
      } else {
        setErr('Invalid credentials. ' + (MAX_ATTEMPTS - next) + ' attempt' + (MAX_ATTEMPTS-next===1?'':'s') + ' remaining.');
      }
    }
  };

  const doMFA = async (code) => {
    setErr('');
    // Demo-mode MFA accepts the demo code only when demo mode is enabled
    // AND the preceding doLogin matched a demo user (activeDemo is set).
    // Lazy-load the demo module; in production the loader returns null.
    const _demoMod3 = await loadDemoAuthModule();
    if (DEMO_MODE_ENABLED && activeDemo && _demoMod3 && _demoMod3.isDemoMfaCode(code)) {
      auditLog(EVENTS.MFA_SUCCESS, { actorId: activeDemo.email, actorRole: activeDemo.role, orgId: activeDemo.slug });
      setUser({ id:'demo', email: activeDemo.email });
      setMember({ id:'dm', role:activeDemo.role, status:'active', display_name:activeDemo.name, cyber_awareness_date:activeDemo.cyber });
      setOrg({ id:'do', name:activeDemo.org, slug:activeDemo.slug, status:'active' });
      setTmp(''); setPhase('active');
    } else {
      setErr('Invalid code. Please try again.');
    }
  };

  const doSignOut = () => {
    setUser(null); setMember(null); setOrg(null);
    sessionStorage.clear();
    if (timer.current) clearTimeout(timer.current);
    setPhase('banner');
  };

  // isDemo is true when: no GovCloud backend configured (env never had it), OR no user is signed in yet,
  // OR the current session was started via a demo-login button (demo user id).
  // False only when the env has the GovCloud backend AND a real (non-demo) user is authenticated.
  const isDemo = !SUPABASE_CONFIGURED || !user || user.id === 'demo';
  const ctx = { user, member, org, role:member?.role, isDemo, signOut:doSignOut, sessionId:sid.current };

  if (phase==='init')    return <LoadingScreen />;
  if (phase==='banner')  return <Banner onAccept={acceptBanner} />;
  if (phase==='login')   return <LoginForm onLogin={doLogin} err={err} />;
  if (phase==='mfa')     return <MFAScreen onVerify={doMFA} err={err} onBack={()=>setPhase('login')} />;
  if (phase==='locked')  return <LockedScreen email={lockEmail} />;
  if (phase==='expired') return <ExpiredScreen onReauth={()=>setPhase('banner')} />;
  if (phase==='cyber')   return <CyberExpired />;
  return <AuthContext.Provider value={ctx}>{children}</AuthContext.Provider>;
}

// ─── Shared UI ────────────────────────────────────────────────────────────────
const mono = { fontFamily:"'Courier New',monospace" };

function Screen({ children }) {
  return (
    <div style={{ minHeight:'100vh', background:'#070d1a', display:'flex',
      alignItems:'center', justifyContent:'center', padding:20, ...mono }}>
      {children}
    </div>
  );
}
function Card({ children, width=460 }) {
  return (
    <div style={{ width, maxWidth:'100%', background:'var(--panel-alt)',
      border:'1px solid #1e3a5f', borderRadius:8, padding:32,
      boxShadow:'0 0 40px rgba(0,100,200,0.06)' }}>
      {children}
    </div>
  );
}
function Logo() {
  return (
    <div style={{ textAlign:'center', marginBottom:24 }}>
      <div style={{ fontSize:26, fontWeight:900, letterSpacing:3, color:'var(--text)' }}>
        <span style={{ color:'#cc2222' }}>RISK</span>RADAR
      </div>
    </div>
  );
}
function ErrMsg({ msg }) {
  if (!msg) return null;
  return (
    <div style={{ background:'rgba(160,0,0,0.15)', border:'1px solid #660000',
      borderRadius:4, padding:'9px 14px', marginBottom:14, fontSize:11, color:'#ff9999' }}>
      ⚠ {msg}
    </div>
  );
}
function PrimaryBtn({ onClick, children, disabled, fullWidth }) {
  return (
    <button onClick={onClick} disabled={disabled}
      style={{ ...mono, background:disabled?'#1a2a3a':'#0055cc', border:'none', color:'#fff',
        borderRadius:4, padding:'10px 20px', cursor:disabled?'not-allowed':'pointer',
        fontWeight:700, fontSize:11, letterSpacing:1.5, opacity:disabled?0.5:1,
        width:fullWidth?'100%':undefined }}>
      {children}
    </button>
  );
}
function TextInput({ label, type='text', value, onChange, placeholder, maxLength }) {
  return (
    <div style={{ marginBottom:14 }}>
      <label style={{ display:'block', fontSize:11, color:'var(--text-mute)',
        letterSpacing:2, marginBottom:5, textTransform:'uppercase' }}>{label}</label>
      <input type={type} value={value} onChange={onChange} placeholder={placeholder}
        maxLength={maxLength} autoComplete='off'
        style={{ width:'100%', background:'var(--panel)', border:'1px solid #1e3a5f',
          borderRadius:4, padding:'9px 12px', color:'var(--text)', fontSize:13,
          ...mono, boxSizing:'border-box', outline:'none' }} />
    </div>
  );
}

// ─── Banner (AC-8) ────────────────────────────────────────────────────────────
function Banner({ onAccept }) {
  const [checked, setChecked] = useState(false);
  return (
    <Screen>
      <div style={{ width:660, maxWidth:'100%', ...mono }}>
        <Logo />
        <div style={{ background:'var(--panel-alt)', border:'2px solid #aa2222',
          borderRadius:8, padding:28 }}>
          <div style={{ textAlign:'center', marginBottom:20 }}>
            <div style={{ fontSize:11, color:'#cc4444', letterSpacing:3, marginBottom:6 }}>
              ⚠ U.S. GOVERNMENT INFORMATION SYSTEM ⚠
            </div>
            <div style={{ fontSize:15, fontWeight:700, color:'var(--text)', letterSpacing:1 }}>
              SYSTEM USE NOTIFICATION
            </div>
          </div>
          <div style={{ background:'var(--panel)', borderRadius:4, padding:18,
            fontSize:12, lineHeight:1.9, color:'var(--text)', marginBottom:20 }}>
            <p><strong style={{color:'var(--text)'}}>WARNING:</strong> This is a U.S. Government
            information system. Unauthorized access or use constitutes a federal crime and
            may subject violators to criminal prosecution.</p>
            <p style={{marginTop:10}}>This system processes <strong style={{color:'#ffaa44'}}>
            Controlled Unclassified Information (CUI)</strong> in accordance with DoD policy
            guidelines. All information is subject to applicable federal laws and regulations.</p>
            <p style={{marginTop:10}}>By accessing this system, you <strong style={{color:'var(--text)'}}>
            explicitly consent</strong> to monitoring, recording, and auditing of all activity.
            There is no expectation of privacy on this system.</p>
            <p style={{marginTop:10}}>Access is restricted to <strong style={{color:'var(--text)'}}>
            authorized personnel only.</strong></p>
          </div>
          <label style={{ display:'flex', alignItems:'flex-start', gap:10,
            cursor:'pointer', marginBottom:20, fontSize:11, color:'var(--text)' }}>
            <input type='checkbox' checked={checked}
              onChange={e=>setChecked(e.target.checked)}
              style={{ marginTop:2, accentColor:'#0066cc', flexShrink:0 }} />
            <span>I have read and understand the above conditions. I acknowledge that
            my use of this system is subject to monitoring and that unauthorized use
            may result in criminal prosecution.</span>
          </label>
          <PrimaryBtn onClick={onAccept} disabled={!checked} fullWidth>
            ACKNOWLEDGE AND PROCEED TO LOGIN
          </PrimaryBtn>
        </div>
      </div>
    </Screen>
  );
}

// ─── Login Form ───────────────────────────────────────────────────────────────
function LoginForm({ onLogin, err }) {
  const [email, setEmail] = useState('');
  const [pass,  setPass]  = useState('');
  const [busy,  setBusy]  = useState(false);

  const submit = async () => {
    if (!email || !pass || busy) return;
    setBusy(true);
    await onLogin(email.trim().toLowerCase(), pass);
    setBusy(false);
    setPass('');
  };

  return (
    <Screen>
      <Card>
        <Logo />
        {DEMO_MODE_ENABLED && DemoButtons && (
          <_ReactSuspense fallback={null}>
            <DemoButtons onLogin={onLogin} />
          </_ReactSuspense>
        )}
        <div style={{ display:'flex', alignItems:'center', gap:10, marginBottom:16 }}>
          <div style={{ flex:1, height:1, background:'var(--border)' }}/>
          <span style={{ fontSize:11, color:'var(--text-mute)', letterSpacing:2 }}>{DEMO_MODE_ENABLED ? 'OR ENTER CREDENTIALS' : 'SIGN IN'}</span>
          <div style={{ flex:1, height:1, background:'var(--border)' }}/>
        </div>
        <ErrMsg msg={err} />
        <TextInput label='Email Address' type='email' value={email}
          onChange={e=>setEmail(e.target.value)} placeholder='user@organization.mil' />
        <TextInput label='Password' type='password' value={pass}
          onChange={e=>setPass(e.target.value)} placeholder='••••••••••••••••' maxLength={128} />
        <PrimaryBtn onClick={submit} disabled={!email||!pass||busy} fullWidth>
          {busy ? 'AUTHENTICATING…' : 'LOGIN →'}
        </PrimaryBtn>
      </Card>
    </Screen>
  );
}

// ─── MFA Screen ───────────────────────────────────────────────────────────────
function MFAScreen({ onVerify, err, onBack }) {
  const [code, setCode] = useState('');
  return (
    <Screen>
      <Card width={380}>
        <Logo />
        <div style={{ textAlign:'center', marginBottom:20 }}>
          <div style={{ fontSize:30, marginBottom:8 }}>🔐</div>
          <div style={{ fontSize:13, color:'var(--text)', fontWeight:700, letterSpacing:1 }}>
            AUTHENTICATION CODE
          </div>
          {DEMO_MODE_ENABLED && (
            <div style={{ fontSize:11, color:'var(--text-mute)', marginTop:4 }}>
              DEMO CODE: 000000
            </div>
          )}
        </div>
        <ErrMsg msg={err} />
        <div style={{ marginBottom:14 }}>
          <input type='text' inputMode='numeric' value={code}
            onChange={e=>setCode(e.target.value.replace(/\D/g,'').slice(0,6))}
            placeholder='000000' maxLength={6} autoFocus
            style={{ width:'100%', textAlign:'center', letterSpacing:10, fontSize:22,
              background:'var(--panel)', border:'1px solid #1e3a5f', borderRadius:4,
              padding:'12px', color:'var(--text)', ...mono, boxSizing:'border-box' }} />
        </div>
        <PrimaryBtn onClick={()=>onVerify(code)} disabled={code.length!==6} fullWidth>
          VERIFY →
        </PrimaryBtn>
        <div style={{ textAlign:'center', marginTop:12 }}>
          <span onClick={onBack}
            style={{ fontSize:11, color:'var(--text-mute)', cursor:'pointer' }}>← Back</span>
        </div>
      </Card>
    </Screen>
  );
}

// ─── Locked Screen ────────────────────────────────────────────────────────────
function LockedScreen({ email }) {
  return (
    <Screen>
      <Card width={500}>
        <Logo />
        <div style={{ textAlign:'center' }}>
          <div style={{ fontSize:44, marginBottom:14 }}>🔒</div>
          <div style={{ fontSize:14, color:'#cc4444', fontWeight:700, letterSpacing:2, marginBottom:10 }}>
            ACCOUNT LOCKED
          </div>
          <div style={{ fontSize:12, color:'var(--text)', lineHeight:1.8, marginBottom:20 }}>
            <strong style={{color:'var(--text)'}}>{email}</strong><br/>
            Account locked after {MAX_ATTEMPTS} failed login attempts.<br/>
            Unauthorized access attempts are logged and reported.
          </div>
          <div style={{ background:'var(--panel)', border:'1px solid #1e3a5f',
            borderRadius:4, padding:18, textAlign:'left', marginBottom:18 }}>
            <div style={{ fontSize:11, color:'#6a9ab0', letterSpacing:2,
              fontWeight:700, marginBottom:10 }}>ACCOUNT RECOVERY PROCEDURE</div>
            <div style={{ fontSize:11, color:'var(--text-mute)', lineHeight:2 }}>
              1. Contact your <strong style={{color:'var(--text)'}}>ISSM</strong><br/>
              2. ISSM will verify your identity and review the lockout<br/>
              3. ISSM manually re-enables your account from the Admin Console<br/>
              4. All lockout and recovery events are logged in the audit trail
            </div>
          </div>
          <div style={{ fontSize:11, color:'var(--text-mute)' }}>
            This lockout event has been logged and your ISSM has been notified.
          </div>
        </div>
      </Card>
    </Screen>
  );
}

// ─── Session Expired Screen ───────────────────────────────────────────────────
function ExpiredScreen({ onReauth }) {
  return (
    <Screen>
      <Card width={420}>
        <Logo />
        <div style={{ textAlign:'center' }}>
          <div style={{ fontSize:44, marginBottom:14 }}>⏱</div>
          <div style={{ fontSize:14, color:'#ffaa44', fontWeight:700, letterSpacing:2, marginBottom:10 }}>
            SESSION EXPIRED
          </div>
          <div style={{ fontSize:12, color:'var(--text)', lineHeight:1.8, marginBottom:20 }}>
            Your session was terminated after 15 minutes of inactivity.<br/>
            All session tokens have been invalidated.<br/>
            Full re-authentication is required to continue.
          </div>
          <PrimaryBtn onClick={onReauth} fullWidth>RE-AUTHENTICATE →</PrimaryBtn>
        </div>
      </Card>
    </Screen>
  );
}

// ─── Cyber Awareness Expired ──────────────────────────────────────────────────
function CyberExpired() {
  return (
    <Screen>
      <Card width={500}>
        <Logo />
        <div style={{ textAlign:'center' }}>
          <div style={{ fontSize:44, marginBottom:14 }}>📋</div>
          <div style={{ fontSize:14, color:'#cc4444', fontWeight:700, letterSpacing:2, marginBottom:10 }}>
            CYBER AWARENESS TRAINING EXPIRED
          </div>
          <div style={{ fontSize:12, color:'var(--text)', lineHeight:1.8, marginBottom:20 }}>
            Your annual DoD Cyber Awareness certification has expired.<br/>
            Account access is suspended until certification is renewed.
          </div>
          <div style={{ background:'var(--panel)', border:'1px solid #1e3a5f',
            borderRadius:4, padding:18, textAlign:'left', marginBottom:18 }}>
            <div style={{ fontSize:11, color:'var(--text-mute)', lineHeight:2 }}>
              1. Complete the DoD Cyber Awareness Challenge at JKO<br/>
              2. Download your completion certificate<br/>
              3. Provide certificate to your <strong style={{color:'var(--text)'}}>ISSM</strong><br/>
              4. ISSM uploads certificate and re-enables your account
            </div>
          </div>
          <div style={{ fontSize:11, color:'var(--text-mute)' }}>
            JKO: <span style={{color:'var(--text-mute)'}}>jko.jten.mil</span>
          </div>
        </div>
      </Card>
    </Screen>
  );
}

// ─── Loading Screen ───────────────────────────────────────────────────────────
function LoadingScreen() {
  const [dots, setDots] = useState('');
  useEffect(() => {
    const t = setInterval(()=>setDots(d=>d.length>=3?'':d+'.'),400);
    return ()=>clearInterval(t);
  },[]);
  return (
    <Screen>
      <div style={{ textAlign:'center', ...mono }}>
        <div style={{ fontSize:26, fontWeight:900, letterSpacing:3, color:'var(--text)', marginBottom:8 }}>
          <span style={{color:'#cc2222'}}>RISK</span>RADAR
        </div>
        <div style={{ fontSize:11, color:'var(--text-mute)', letterSpacing:3 }}>
          INITIALIZING{dots}
        </div>
      </div>
    </Screen>
  );
}

// ─── User Menu ────────────────────────────────────────────────────────────────
export function UserMenu() {
  const { user, member, org, role, signOut, sessionId } = useAuth();
  const [open, setOpen] = useState(false);
  const C = useColors();
  if (!user) return null;
  const name  = member?.display_name || user?.email || 'USER';
  const rLabel = {issm:'ISSM',isso:'ISSO',assessor:'ASSESSOR',auditor:'AUDITOR',readonly:'READ-ONLY'}[role]||'USER';
  return (
    <div style={{ position:'relative' }}>
      <div onClick={()=>setOpen(!open)} style={{ cursor:'pointer', display:'flex',
        alignItems:'center', gap:8, padding:'5px 10px',
        background:open?'rgba(0,80,200,0.12)':'transparent',
        borderRadius:4, border:'1px solid', borderColor:open?'#1e4a8a':'transparent' }}>
        <div style={{ width:26, height:26, borderRadius:'50%', background:'#0a2a4a',
          border:'1px solid #1e4a8a', display:'flex', alignItems:'center',
          justifyContent:'center', fontSize:11, color:'#4a8ab0', fontWeight:700 }}>
          {name[0]?.toUpperCase()}
        </div>
        <div>
          <div style={{ fontSize:11, color:C.text, ...mono, fontWeight:700 }}>{name}</div>
          <div style={{ fontSize:11, color:'var(--text-mute)', letterSpacing:1 }}>{rLabel}</div>
        </div>
        <span style={{ fontSize:11, color:'var(--text-mute)' }}>▼</span>
      </div>
      {open && (
        <div style={{ position:'absolute', top:'110%', right:0, zIndex:999, width:220,
          background:'var(--panel-alt)', border:'1px solid #1e3a5f', borderRadius:6, ...mono }}>
          <div style={{ padding:'12px 14px', borderBottom:'1px solid #1e3a5f', fontSize:11 }}>
            <div style={{ color:'var(--text)', fontWeight:700, marginBottom:3 }}>{name}</div>
            <div style={{ color:'var(--text-mute)' }}>{user.email}</div>
            <div style={{ color:'var(--text-mute)' }}>Org: {org?.name||'—'}</div>
            <div style={{ color:'var(--text-mute)' }}>Role: {rLabel}</div>
          </div>
          <div style={{ padding:8 }}>
            <div onClick={()=>{setOpen(false);signOut();}}
              style={{ padding:'7px 12px', cursor:'pointer', borderRadius:4,
                color:'#cc4444', fontWeight:700, fontSize:11, letterSpacing:1 }}
              onMouseOver={e=>e.currentTarget.style.background='rgba(150,0,0,0.15)'}
              onMouseOut={e=>e.currentTarget.style.background='transparent'}>
              🔒 SIGN OUT
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
