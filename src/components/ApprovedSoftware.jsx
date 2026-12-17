import { useState, useMemo } from 'react';
// Demo fixtures: aliased to an empty stub in production builds (vite.config.js).
import { DEMO_HW, DEMO_SW } from '../demo/approvedInventoryFixtures.js';
const mono = { fontFamily:"'Courier New',monospace" };
const IS_HW = false;
const STORE_KEY = IS_HW ? 'rr_approved_hw_v1' : 'rr_approved_sw_v1';

const STATUS_COLOR = { 'Approved':'#00aa44', 'Approved with Conditions':'#cc8800', 'Pending Review':'#cc6600', 'Deprecated':'#555', 'Denied':'#cc2222' };
const CAT_COLORS_HW = { 'Workstation':'#0055cc', 'Server':'#7700cc', 'Network Device':'#cc6600', 'Peripheral':'#00aa44', 'Storage':'#aaaa00', 'Mobile':'#cc44aa', 'Other':'#555' };
const CAT_COLORS_SW = { 'Operating System':'#7700cc', 'Security Tool':'#cc2222', 'Office / Productivity':'#0055cc', 'Development':'#cc6600', 'Network / Monitoring':'#00aa44', 'Database':'#aaaa00', 'Virtualization':'#cc44aa', 'Communication':'#555', 'Other':'#555' };
const CAT_COLORS = IS_HW ? CAT_COLORS_HW : CAT_COLORS_SW;
const STIG_COLOR = { 'Yes':'#00aa44', 'No':'#cc2222', 'Partial':'#cc8800' };

function loadItems() {
  try { const s=JSON.parse(localStorage.getItem(STORE_KEY)||'null'); return s||null; } catch { return null; }
}

export default function ApprovedList({ readOnly = false }) {
  const [search,    setSearch]    = useState('');
  const [catFilter, setCatFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [expanded,  setExpanded]  = useState(null);
  const [showAdd,   setShowAdd]   = useState(false);
  const [form,      setForm]      = useState({});
  const [items,     setItems]     = useState(() => loadItems() || (IS_HW ? DEMO_HW : DEMO_SW));

  const save = (newItems) => { setItems(newItems); try { localStorage.setItem(STORE_KEY, JSON.stringify(newItems)); } catch {} };
  const setF = (k,v) => setForm(f=>({...f,[k]:v}));

  const cats = [...new Set(items.map(i=>i.cat))].sort();
  const statuses = [...new Set(items.map(i=>i.status))].sort();

  const filtered = useMemo(()=>items.filter(i=>{
    const ms = !search || i.name?.toLowerCase().includes(search.toLowerCase()) ||
               (i.mfg||i.vendor||'').toLowerCase().includes(search.toLowerCase()) ||
               (i.model||i.version||'').toLowerCase().includes(search.toLowerCase()) ||
               (i.itr||'').toLowerCase().includes(search.toLowerCase());
    const mc = catFilter==='all' || i.cat===catFilter;
    const mst = statusFilter==='all' || i.status===statusFilter;
    return ms && mc && mst;
  }), [items, search, catFilter, statusFilter]);

  const addItem = () => {
    if (!form.name) return;
    const newItem = { ...form, id:'item_'+Date.now(), status: form.status||'Pending Review' };
    save([...items, newItem]);
    setForm({}); setShowAdd(false);
  };

  const nameField = IS_HW ? 'Device Name' : 'Software Name';
  const secondField = IS_HW ? 'Manufacturer' : 'Vendor';
  const thirdField = IS_HW ? 'Model' : 'Approved Version(s)';

  return (
    <div style={{padding:'20px 24px',maxWidth:860,...mono,color:'var(--text)'}}>
      <div style={{marginBottom:16}}>
        <div style={{fontSize:16,fontWeight:700,color:'var(--text)',letterSpacing:1,marginBottom:2}}>
          {IS_HW ? '🖥️ APPROVED HARDWARE LIST' : '💿 APPROVED SOFTWARE LIST'}
        </div>
        <div style={{fontSize:11,color:'var(--text-mute)',lineHeight:1.8}}>
          {IS_HW
            ? 'ISSM/ISSO maintained · Read-only for System/Network Admins · All items ITR-approved'
            : 'ISSM/ISSO maintained · Minor upgrades noted · Major version changes require ITR'}
        </div>
      </div>

      {/* Stats */}
      <div style={{display:'flex',gap:10,marginBottom:14,flexWrap:'wrap'}}>
        {[
          ['Total', items.length, 'var(--text-mute)'],
          ['Approved', items.filter(i=>i.status==='Approved').length, '#00aa44'],
          ['Conditional', items.filter(i=>i.status==='Approved with Conditions').length, '#cc8800'],
          ['Pending', items.filter(i=>i.status==='Pending Review').length, '#cc6600'],
          ['Deprecated', items.filter(i=>i.status==='Deprecated').length, '#555'],
        ].map(([label,val,color])=>(
          <div key={label} style={{background:'var(--panel)',border:'1px solid #1e3a5f',
            borderRadius:4,padding:'6px 12px',textAlign:'center',minWidth:70}}>
            <div style={{fontSize:18,fontWeight:700,color}}>{val}</div>
            <div style={{fontSize:11,color:'var(--text-mute)'}}>{label}</div>
          </div>
        ))}
      </div>

      {/* Controls */}
      <div style={{display:'flex',gap:8,marginBottom:14,flexWrap:'wrap',alignItems:'center'}}>
        <input value={search} onChange={e=>setSearch(e.target.value)}
          placeholder={`Search ${IS_HW?'hardware':'software'}...`}
          style={{...mono,flex:1,minWidth:160,background:'var(--panel)',border:'1px solid #1e3a5f',
            borderRadius:3,padding:'5px 10px',color:'var(--text)',fontSize:11,outline:'none'}}/>
        <select value={catFilter} onChange={e=>setCatFilter(e.target.value)}
          style={{...mono,background:'var(--panel)',border:'1px solid #1e3a5f',
            borderRadius:3,padding:'5px 8px',color:'var(--text)',fontSize:11}}>
          <option value='all'>All categories</option>
          {cats.map(c=><option key={c} value={c}>{c}</option>)}
        </select>
        <select value={statusFilter} onChange={e=>setStatusFilter(e.target.value)}
          style={{...mono,background:'var(--panel)',border:'1px solid #1e3a5f',
            borderRadius:3,padding:'5px 8px',color:'var(--text)',fontSize:11}}>
          <option value='all'>All statuses</option>
          {statuses.map(s=><option key={s} value={s}>{s}</option>)}
        </select>
        {!readOnly && (
          <button onClick={()=>setShowAdd(!showAdd)}
            style={{...mono,background:showAdd?'#333':'#0055cc',border:'none',
              borderRadius:3,padding:'5px 14px',cursor:'pointer',
              color:showAdd?'#888':'#fff',fontSize:11,fontWeight:700}}>
            {showAdd?'✕ CANCEL':'+ ADD ITEM'}
          </button>
        )}
      </div>

      {/* Add form */}
      {showAdd && (
        <div style={{background:'var(--panel-alt)',border:'1px solid #1e3a5f',borderRadius:6,padding:16,marginBottom:14}}>
          <div style={{fontSize:11,fontWeight:700,color:'var(--text)',marginBottom:12,letterSpacing:1}}>
            ADD {IS_HW?'HARDWARE':'SOFTWARE'} ITEM
          </div>
          <div style={{display:'grid',gridTemplateColumns:'1fr 1fr',gap:10,marginBottom:12}}>
            {[
              [nameField,'name','Required'],
              [secondField,IS_HW?'mfg':'vendor',''],
              [thirdField,IS_HW?'model':'version',''],
              ['ITR Number','itr','e.g. ITR-005'],
              ['Status','status',''],
              ['Category','cat',''],
            ].map(([label,key,ph])=>(
              <div key={key}>
                <label style={{display:'block',fontSize:11,color:'var(--text-mute)',letterSpacing:2,marginBottom:4}}>{label.toUpperCase()}</label>
                {key==='status'?(
                  <select value={form[key]||''} onChange={e=>setF(key,e.target.value)}
                    style={{...mono,width:'100%',background:'var(--panel)',border:'1px solid #1e3a5f',
                      borderRadius:3,padding:'7px 10px',color:'var(--text)',fontSize:11,boxSizing:'border-box'}}>
                    <option value=''>Select status</option>
                    {Object.keys(STATUS_COLOR).map(s=><option key={s} value={s}>{s}</option>)}
                  </select>
                ):key==='cat'?(
                  <select value={form[key]||''} onChange={e=>setF(key,e.target.value)}
                    style={{...mono,width:'100%',background:'var(--panel)',border:'1px solid #1e3a5f',
                      borderRadius:3,padding:'7px 10px',color:'var(--text)',fontSize:11,boxSizing:'border-box'}}>
                    <option value=''>Select category</option>
                    {Object.keys(CAT_COLORS).map(c=><option key={c} value={c}>{c}</option>)}
                  </select>
                ):(
                  <input value={form[key]||''} onChange={e=>setF(key,e.target.value)}
                    placeholder={ph}
                    style={{...mono,width:'100%',background:'var(--panel)',border:'1px solid #1e3a5f',
                      borderRadius:3,padding:'7px 10px',color:'var(--text)',fontSize:11,
                      boxSizing:'border-box',outline:'none'}}/>
                )}
              </div>
            ))}
          </div>
          <input value={form.notes||''} onChange={e=>setF('notes',e.target.value)}
            placeholder='Notes / conditions...'
            style={{...mono,width:'100%',background:'var(--panel)',border:'1px solid #1e3a5f',
              borderRadius:3,padding:'7px 10px',color:'var(--text)',fontSize:11,
              boxSizing:'border-box',outline:'none',marginBottom:12}}/>
          <button onClick={addItem} disabled={!form.name}
            style={{...mono,background:form.name?'#0055cc':'#1a2a3a',border:'none',
              borderRadius:3,padding:'8px 20px',cursor:form.name?'pointer':'not-allowed',
              color:form.name?'#fff':'var(--text-mute)',fontSize:11,fontWeight:700}}>
            ADD ITEM →
          </button>
        </div>
      )}

      {/* List */}
      <div style={{display:'flex',flexDirection:'column',gap:6}}>
        {filtered.map(item=>{
          const isOpen = expanded===item.id;
          const statusColor = STATUS_COLOR[item.status]||'var(--text-mute)';
          const catColor    = CAT_COLORS[item.cat]||'var(--text-mute)';
          return (
            <div key={item.id} onClick={()=>setExpanded(isOpen?null:item.id)}
              style={{background:'var(--panel)',border:'1px solid '+(isOpen?'#1e3a8f':'var(--border-dim)'),
                borderLeft:'3px solid '+statusColor,borderRadius:5,padding:'10px 14px',
                cursor:'pointer',transition:'border-color 0.15s'}}>
              <div style={{display:'flex',alignItems:'center',gap:8,flexWrap:'wrap'}}>
                <span style={{fontSize:11,fontWeight:700,color:catColor,
                  border:'1px solid '+catColor+'44',borderRadius:2,padding:'3px 9px',whiteSpace:'nowrap'}}>
                  {item.cat}
                </span>
                <span style={{fontSize:12,fontWeight:700,color:'var(--text)',flex:1}}>{item.name}</span>
                <span style={{fontSize:11,fontWeight:700,color:statusColor,
                  border:'1px solid '+statusColor+'44',borderRadius:2,padding:'1px 8px',whiteSpace:'nowrap'}}>
                  {item.status}
                </span>
                {item.stigAvail && (
                  <span style={{fontSize:11,color:STIG_COLOR[item.stigAvail]||'#555',
                    border:'1px solid '+(STIG_COLOR[item.stigAvail]||'#555')+'44',
                    borderRadius:2,padding:'3px 9px'}}>
                    STIG: {item.stigAvail}
                  </span>
                )}
                <span style={{fontSize:11,color:'var(--text-mute)',flexShrink:0}}>{isOpen?'▲':'▼'}</span>
              </div>
              <div style={{fontSize:11,color:'var(--text-mute)',marginTop:3}}>
                {IS_HW
                  ? (item.mfg||'') + (item.model?' · '+item.model:'') + (item.itr?' · '+item.itr:'')
                  : (item.vendor||'') + (item.version?' · v'+item.version:'') + (item.latestPatch?' · Patch: '+item.latestPatch:'') + (item.itr&&item.itr!=='N/A'?' · '+item.itr:'')
                }
              </div>
              {isOpen && (
                <div style={{borderTop:'1px solid #0d2040',marginTop:10,paddingTop:10,
                  display:'grid',gridTemplateColumns:'1fr 1fr',gap:6,fontSize:11}}>
                  {IS_HW ? <>
                    {item.classification&&<div><span style={{color:'var(--text-mute)'}}>Classification: </span><span style={{color:'var(--text)'}}>{item.classification}</span></div>}
                    {item.approvedBy&&<div><span style={{color:'var(--text-mute)'}}>Approved by: </span><span style={{color:'var(--text)'}}>{item.approvedBy}</span></div>}
                    {item.conditions&&<div style={{gridColumn:'1/-1'}}><span style={{color:'#cc8800'}}>⚠ Conditions: </span><span style={{color:'var(--text)'}}>{item.conditions}</span></div>}
                  </> : <>
                    {item.license&&<div><span style={{color:'var(--text-mute)'}}>License: </span><span style={{color:'var(--text)'}}>{item.license}</span></div>}
                    {item.classification&&<div><span style={{color:'var(--text-mute)'}}>Classification: </span><span style={{color:'var(--text)'}}>{item.classification}</span></div>}
                    {item.minorUpgrade&&<div style={{gridColumn:'1/-1'}}><span style={{color:'var(--text-mute)'}}>Minor upgrades: </span><span style={{color:item.minorUpgrade.includes('auto')?'#00aa44':'#cc8800'}}>{item.minorUpgrade}</span></div>}
                    {item.stigBench&&<div style={{gridColumn:'1/-1'}}><span style={{color:'var(--text-mute)'}}>STIG: </span><span style={{color:'var(--text)'}}>{item.stigBench}</span></div>}
                    {item.conditions&&<div style={{gridColumn:'1/-1'}}><span style={{color:'#cc8800'}}>⚠ Conditions: </span><span style={{color:'var(--text)'}}>{item.conditions}</span></div>}
                  </>}
                  {item.notes&&<div style={{gridColumn:'1/-1'}}><span style={{color:'var(--text-mute)'}}>Notes: </span><span style={{color:'var(--text)'}}>{item.notes}</span></div>}
                  {item.approvedBy&&!IS_HW&&<div><span style={{color:'var(--text-mute)'}}>Approved by: </span><span style={{color:'var(--text)'}}>{item.approvedBy}</span></div>}
                </div>
              )}
            </div>
          );
        })}
        {filtered.length===0&&(
          <div style={{textAlign:'center',padding:30,color:'var(--text-mute)',fontSize:12}}>
            {items.length ? 'No items match your search' : `No approved ${IS_HW ? 'hardware' : 'software'} yet. Add the first item once it clears ITR review.`}
          </div>
        )}
      </div>

      <div style={{marginTop:16,fontSize:11,color:'var(--text-mute)',lineHeight:1.8,
        background:'rgba(0,0,0,0.2)',border:'1px solid #0d2040',borderRadius:4,padding:'8px 14px'}}>
        Read-only access for System Admins, Network Admins, Security Admins · ISSM/ISSO can add/edit items · All items require ITR approval · Phase 4: synced to GovCloud RDS
      </div>
    </div>
  );
}
