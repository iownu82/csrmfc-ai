import { useState } from 'react';
import { sha256 } from '../auth/crypto.js';
// Demo fixtures: aliased to an empty stub in production builds (vite.config.js).
import { DEMO_UPDATES, DEMO_LAST_POLLED } from '../demo/updatesFeedFixtures.js';

const mono={fontFamily:"'Courier New',monospace"};
const SEV_C={CRITICAL:'#E63946',HIGH:'#FF8800',MEDIUM:'#E6B800',LOW:'var(--text-mute)',INFO:'var(--text-mute)'};
const CAT_L={CVE:'CVE',IAVA:'IAVA/IAVB',KEV:'CISA KEV',STIG_UPDATE:'STIG',POLICY:'POLICY',CNSSI:'CNSSI 1253',JSIG:'JSIG'};
function Chip({label,color}){
  return <span style={{fontSize:11,padding:'3px 9px',borderRadius:3,fontWeight:700,
    background:color+'22',color,border:'1px solid '+color}}>{label}</span>;
}

export default function UpdatesFeed(){
  const [items,setItems]=useState(DEMO_UPDATES);
  const [sel,setSel]=useState(new Set());
  const [filter,setFilter]=useState('ALL');
  const [busy,setBusy]=useState(false);
  const [pkg,setPkg]=useState(null);

  const counts={CRITICAL:items.filter(u=>u.sev==='CRITICAL').length,
    HIGH:items.filter(u=>u.sev==='HIGH').length,
    pending:items.filter(u=>!u.transferred).length};

  const shown=filter==='ALL'?items:filter==='PENDING'?items.filter(u=>!u.transferred):items.filter(u=>u.sev===filter||u.cat===filter);

  const toggle=id=>setSel(p=>{const n=new Set(p);n.has(id)?n.delete(id):n.add(id);return n;});
  const selAll=()=>setSel(new Set(shown.filter(u=>!u.transferred).map(u=>u.id)));
  const selCrit=()=>setSel(new Set(items.filter(u=>u.sev==='CRITICAL'&&!u.transferred).map(u=>u.id)));

  const genISO=async()=>{
    if(!sel.size)return;
    setBusy(true);
    await new Promise(r=>setTimeout(r,1500));
    const picked=items.filter(u=>sel.has(u.id));
    const manifest={version:'2026.04.06-'+String(Math.floor(Math.random()*999)).padStart(3,'0'),
      generated:new Date().toISOString(),classification:'UNCLASSIFIED//CUI',
      method:'DVD_ISO',count:picked.length,
      critical:picked.filter(i=>i.sev==='CRITICAL').length,
      items:picked.map(i=>({id:i.id,source:i.source,title:i.title,severity:i.sev}))};
    const hash=await sha256(JSON.stringify(manifest));
    setPkg({manifest,hash});
    setItems(p=>p.map(u=>sel.has(u.id)?{...u,transferred:true}:u));
    setSel(new Set());
    setBusy(false);
  };

  const FILTERS=['ALL','PENDING','CRITICAL','HIGH','CVE','IAVA','KEV','STIG_UPDATE','POLICY','CNSSI','JSIG'];

  return(
    <div style={{padding:24,...mono,color:'var(--text)'}}>
      <div style={{display:'flex',justifyContent:'space-between',alignItems:'flex-start',marginBottom:18}}>
        <div>
          <div style={{fontSize:16,fontWeight:900,color:'var(--text)',letterSpacing:2}}>🔄 SECURITY UPDATES</div>
          <div style={{fontSize:10,color:'var(--text-mute)',marginTop:3}}>
            Sources: NIST NVD · CISA KEV · DISA STIG/IAVA · CMMC AB · DoD CIO · CNSSI 1253 · JSIG · {DEMO_LAST_POLLED ? `Last polled: ${DEMO_LAST_POLLED}` : 'Feeds not connected — not yet polled'}
          </div>
        </div>
        <div style={{display:'flex',gap:8}}>
          {[['CRITICAL',counts.CRITICAL,'#cc4444','#660000'],['HIGH',counts.HIGH,'#ffaa44','#664400'],
            ['PENDING',counts.pending,'#4a9fd4','#004488']].map(([l,n,c,b])=>(
            <div key={l} style={{fontSize:10,padding:'4px 10px',borderRadius:4,
              background:'rgba(0,0,0,0.3)',border:'1px solid '+b,color:c}}>
              {l}: {n}
            </div>
          ))}
        </div>
      </div>

      {pkg&&(
        <div style={{background:'rgba(0,100,40,0.1)',border:'2px solid #006622',borderRadius:8,
          padding:18,marginBottom:18,display:'flex',justifyContent:'space-between'}}>
          <div>
            <div style={{fontSize:13,fontWeight:700,color:'#00cc66',marginBottom:6}}>
              💿 PACKAGE READY — {pkg.manifest.version}
            </div>
            <div style={{fontSize:10,color:'var(--text-mute)',lineHeight:1.8}}>
              {pkg.manifest.count} items · {pkg.manifest.critical} critical ·
              SHA-256: <span style={{color:'#00aa44'}}>{pkg.hash.slice(0,24)}...</span><br/>
              Burn to DVD · Verify hash on classified side before import
            </div>
          </div>
          <button onClick={()=>setPkg(null)} style={{...mono,fontSize:10,background:'transparent',
            border:'1px solid #1e3a5f',color:'var(--text-mute)',borderRadius:4,padding:'4px 10px',cursor:'pointer'}}>
            DISMISS
          </button>
        </div>
      )}

      <div style={{display:'flex',gap:4,marginBottom:14,flexWrap:'wrap'}}>
        {FILTERS.map(f=>(
          <button key={f} onClick={()=>setFilter(f)} style={{...mono,fontSize:9,fontWeight:700,
            background:filter===f?'var(--panel-active)':'transparent',
            border:'1px solid '+(filter===f?'#0066cc':'var(--border)'),
            color:filter===f?'#4a9fd4':'var(--text-mute)',borderRadius:4,padding:'4px 10px',cursor:'pointer'}}>
            {f.replace('_',' ')}
          </button>
        ))}
      </div>

      <div style={{display:'flex',gap:8,marginBottom:16,alignItems:'center',
        paddingBottom:12,borderBottom:'1px solid #1e3a5f'}}>
        <button onClick={selAll} style={{...mono,fontSize:10,fontWeight:700,background:'transparent',
          border:'1px solid #1e3a5f',color:'var(--text-mute)',borderRadius:4,padding:'6px 12px',cursor:'pointer'}}>
          SELECT ALL PENDING ({shown.filter(u=>!u.transferred).length})
        </button>
        <button onClick={selCrit} style={{...mono,fontSize:10,fontWeight:700,
          background:'rgba(180,0,0,0.1)',border:'1px solid #660000',color:'#cc4444',
          borderRadius:4,padding:'6px 12px',cursor:'pointer'}}>
          CRITICAL ONLY
        </button>
        <div style={{flex:1}}/>
        <span style={{fontSize:10,color:'var(--text-mute)'}}>{sel.size} selected</span>
        <button onClick={genISO} disabled={!sel.size||busy}
          style={{...mono,fontSize:10,fontWeight:700,
            background:sel.size?'#003366':'var(--row-a)',
            border:'1px solid '+(sel.size?'#0055aa':'var(--border)'),
            color:sel.size?'#4a9fd4':'var(--text-mute)',
            borderRadius:4,padding:'7px 14px',cursor:sel.size?'pointer':'not-allowed'}}>
          {busy?'⏳ GENERATING…':'💿 GENERATE DVD ISO'}
        </button>
        <button onClick={()=>alert('DoD SAFE requires AO approval. Submit transfer request.')}
          disabled={!sel.size} style={{...mono,fontSize:10,fontWeight:700,
            background:sel.size?'#002244':'var(--row-a)',
            border:'1px solid '+(sel.size?'#004488':'var(--border)'),
            color:sel.size?'#4a8ab0':'var(--text-mute)',
            borderRadius:4,padding:'7px 14px',cursor:sel.size?'pointer':'not-allowed'}}>
          📁 DoD SAFE
        </button>
      </div>

      <div style={{display:'grid',gap:8}}>
        {!shown.length&&(
          <div style={{fontSize:11,color:'var(--text-mute)',padding:'16px 4px'}}>
            {items.length?'No updates match this filter.':'No advisories yet. Security update feeds are not connected in this deployment.'}
          </div>
        )}
        {shown.map(u=>(
          <div key={u.id} onClick={()=>!u.transferred&&toggle(u.id)}
            style={{background:sel.has(u.id)?'var(--panel-active)':'var(--panel)',
              border:'1px solid '+(sel.has(u.id)?'#0066cc':u.transferred?'#0d2a1a':'var(--border)'),
              borderRadius:6,padding:14,cursor:u.transferred?'default':'pointer',opacity:u.transferred?0.6:1}}>
            <div style={{display:'flex',alignItems:'flex-start',gap:12}}>
              <div style={{width:18,flexShrink:0,marginTop:2}}>
                {u.transferred
                  ?<span style={{color:'#00aa44',fontSize:14}}>✓</span>
                  :<div style={{width:16,height:16,border:'2px solid '+(sel.has(u.id)?'#0066cc':'var(--text-mute)'),
                    borderRadius:3,background:sel.has(u.id)?'#0066cc':'transparent',
                    display:'flex',alignItems:'center',justifyContent:'center'}}>
                    {sel.has(u.id)&&<span style={{color:'#fff',fontSize:11}}>✓</span>}
                  </div>}
              </div>
              <div style={{flex:1}}>
                <div style={{display:'flex',alignItems:'center',gap:8,marginBottom:5,flexWrap:'wrap'}}>
                  <Chip label={u.sev} color={SEV_C[u.sev]||'#888'}/>
                  <Chip label={CAT_L[u.cat]||u.cat} color='#4a8ab0'/>
                  <span style={{fontSize:11,color:'var(--text-mute)',fontWeight:700}}>{u.source}</span>
                  <span style={{fontSize:11,color:'var(--text-mute)'}}>· {u.date}</span>
                  {u.cvss&&<span style={{fontSize:11,color:'#ffaa44',fontWeight:700}}>CVSS {u.cvss}</span>}
                  {u.transferred&&<span style={{fontSize:11,color:'#00aa44',fontWeight:700}}>✓ TRANSFERRED</span>}
                </div>
                <div style={{fontSize:13,fontWeight:700,color:'var(--text)',marginBottom:4}}>{u.title}</div>
                <div style={{fontSize:11,color:'var(--text)',lineHeight:1.7}}>{u.desc}</div>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}