/**
 * CSRMFC AI — Demo Quick-Login Buttons
 *
 * This component is React.lazy-loaded from Auth.jsx and ONLY when
 * DEMO_MODE_ENABLED is true at build time. Vite emits a separate chunk
 * for this file; production builds (VITE_DEMO_MODE != '1') never fetch it.
 *
 * Keep all demo-user references isolated in this file + src/demo/users.js
 * so that a 3PAO bundle review can observe "demo code lives in src/demo/*
 * and is not reachable from the production bundle".
 */

import { DEMO_ISSM, DEMO_SA, DEMO_ISSO } from './users.js';

export default function DemoButtons({ onLogin }) {
  return (
    <div style={{ background:'rgba(0,80,160,0.1)', border:'1px solid #003366',
      borderRadius:4, padding:12, marginBottom:16, textAlign:'center' }}>
      <div style={{ fontSize:11, color:'var(--text-mute)', marginBottom:8 }}>DEMO MODE</div>
      <button
        onClick={()=>onLogin(DEMO_ISSM.email, DEMO_ISSM.pass)}
        style={{width:'100%',background:'#0066cc',border:'1px solid #0088dd',borderRadius:4,
          padding:'12px 0',cursor:'pointer',color:'#fff',fontSize:13,fontWeight:700,
          fontFamily:"'Courier New',monospace",letterSpacing:1}}>
        ⚡ QUICK DEMO LOGIN (ISSM)
      </button>
      <div style={{marginTop:6}}>
        <button
          onClick={()=>onLogin(DEMO_SA.email, DEMO_SA.pass)}
          style={{width:'100%',background:'#1a3a6b',border:'1px solid #2a5a9b',borderRadius:4,
            padding:'10px 0',cursor:'pointer',color:'#a0c8f0',fontSize:13,fontWeight:700,
            fontFamily:"'Courier New',monospace",letterSpacing:1}}>
          🔒 DEMO LOGIN — SYSTEM ADMIN
        </button>
      </div>
      <div style={{marginTop:6}}>
        <button
          onClick={()=>onLogin(DEMO_ISSO.email, DEMO_ISSO.pass)}
          style={{width:'100%',background:'#1a4a2a',border:'1px solid #2a7a4a',borderRadius:4,
            padding:'10px 0',cursor:'pointer',color:'#a0f0c0',fontSize:13,fontWeight:700,
            fontFamily:"'Courier New',monospace",letterSpacing:1}}>
          🛡 DEMO LOGIN — ISSO
        </button>
      </div>
    </div>
  );
}
