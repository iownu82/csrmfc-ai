import { useCallback, useEffect, useState } from 'react';
import { fetchThreatIntel } from '../services/threatIntelService.js';
import { formatLocal, nvdUrl, timeAgo } from '../utils/threatIntel.js';

const mono = { fontFamily:"'Courier New',monospace" };

// Threat-intel feeds are fetched server-side, hourly, by the threat-intel
// Lambda inside the GovCloud boundary and read here through our API
// (GET /feeds/threat-intel, Cognito JWT). The browser never contacts a feed
// host, a third-party proxy or a commercial AI API (SC-7, AC-4, SA-9);
// deploy-frontend fails the build if such an endpoint appears in the bundle.
//
// All article fields render as React text nodes; there is no innerHTML.
// Thumbnails are intentionally not shown: the CSP img-src allows only our
// own origin, so remote enclosure images would be blocked anyway.

// Sources the page expects. Used to show a per-source "temporarily
// unavailable" state when the API itself cannot be reached.
const KNOWN_FEEDS = [
  { id:'thehackernews', label:'The Hacker News', category:'threat-intel' },
];

const CATEGORY_LABEL = { 'threat-intel':'THREAT INTEL' };
const LEGACY_CACHE_KEY = 'rr_cyber_news_v2';
const UNAVAILABLE = 'temporarily unavailable';

function mergeWithKnown(feeds) {
  const byId = new Map(feeds.map(f => [f.id, f]));
  const missing = KNOWN_FEEDS.filter(k => !byId.has(k.id))
    .map(k => ({ ...k, status:'unavailable', lastSuccessAt:null, items:[] }));
  return [...feeds, ...missing];
}

function CveChips({ cves }) {
  if (!cves.length) return null;
  return (
    <div style={{display:'flex',flexWrap:'wrap',gap:6,marginTop:6}}>
      {cves.map(cve => (
        <a key={cve} href={nvdUrl(cve)} target="_blank" rel="noopener noreferrer"
          title={`${cve}: open the NVD record in a new tab`}
          style={{fontSize:10,fontWeight:700,padding:'1px 6px',borderRadius:3,textDecoration:'none',
            color:'#ff9b3d',border:'1px solid rgba(255,155,61,0.5)',background:'rgba(255,155,61,0.08)'}}>
          {cve}
        </a>
      ))}
    </div>
  );
}

function Item({ item }) {
  const when = item.publishedAt;
  return (
    <article data-testid="ti-item" style={{padding:'10px 0',borderBottom:'1px solid var(--border)'}}>
      <div style={{fontSize:13,fontWeight:700,lineHeight:1.5}}>
        {item.link
          ? <a href={item.link} target="_blank" rel="noopener noreferrer"
              style={{color:'var(--text)',textDecoration:'none'}}>{item.title}</a>
          : item.title}
      </div>
      <div style={{fontSize:10,color:'var(--text-mute)',marginTop:2}}>
        {[item.author, when && formatLocal(when), when && timeAgo(when)].filter(Boolean).join(' · ')}
      </div>
      {item.summary && (
        <div style={{fontSize:11,color:'var(--text-dim, var(--text))',lineHeight:1.7,marginTop:4}}>
          {item.summary}
        </div>
      )}
      <CveChips cves={item.cves} />
    </article>
  );
}

function FeedSection({ feed }) {
  const down = feed.status !== 'ok';
  return (
    <section data-testid={`ti-feed-${feed.id}`} style={{background:'var(--panel)',border:'1px solid var(--border)',
      borderRadius:6,padding:'12px 16px',marginBottom:14}}>
      <div style={{display:'flex',alignItems:'baseline',gap:10,marginBottom:6}}>
        <div style={{fontSize:13,fontWeight:700,color:'var(--text)'}}>{feed.label}</div>
        <div style={{fontSize:10,color:'var(--text-mute)'}}>
          {feed.lastSuccessAt ? `updated ${timeAgo(feed.lastSuccessAt)}` : ''}
        </div>
      </div>
      {down && (
        <div role="status" style={{fontSize:11,color:'#e0a030',margin:'4px 0 8px'}}>
          {feed.label}: {UNAVAILABLE}
          {feed.items.length > 0 && feed.lastSuccessAt &&
            ` (showing items from the last successful fetch, ${formatLocal(feed.lastSuccessAt)})`}
        </div>
      )}
      {feed.items.map(it => <Item key={it.id} item={it} />)}
      {!down && feed.items.length === 0 && (
        <div style={{fontSize:11,color:'var(--text-mute)'}}>No items in the last 30 days.</div>
      )}
    </section>
  );
}

export default function CyberNewsFeed() {
  const [feeds, setFeeds] = useState(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    let res;
    try { res = await fetchThreatIntel(); } catch { res = { ok:false }; }
    setFeeds(mergeWithKnown(res.ok ? res.feeds : []));
    setLoading(false);
  }, []);

  useEffect(() => {
    // Drop any cache written by the old browser-side fetcher (removed).
    try { localStorage.removeItem(LEGACY_CACHE_KEY); } catch {}
    load();
  }, [load]);

  const byCategory = {};
  for (const f of feeds || []) (byCategory[f.category] ||= []).push(f);

  return (
    <div style={{padding:'20px 24px',maxWidth:860,...mono,color:'var(--text)'}}>
      <div style={{display:'flex',alignItems:'flex-start',justifyContent:'space-between',marginBottom:16}}>
        <div>
          <div style={{fontSize:16,fontWeight:700,color:'var(--text)',letterSpacing:1,marginBottom:2}}>
            📡 CYBER INTELLIGENCE FEED
          </div>
          <div style={{fontSize:11,color:'var(--text-mute)',lineHeight:1.8}}>
            Fetched hourly server-side inside the GovCloud boundary · times shown in your local time zone
          </div>
        </div>
        <button onClick={load} disabled={loading}
          style={{...mono,fontSize:11,padding:'4px 10px',background:'transparent',color:'var(--text)',
            border:'1px solid var(--border)',borderRadius:4,cursor:loading?'default':'pointer'}}>
          {loading ? 'LOADING…' : '↻ REFRESH'}
        </button>
      </div>

      {loading && !feeds && <div style={{fontSize:11,color:'var(--text-mute)'}}>Loading threat intel…</div>}

      {Object.entries(byCategory).map(([cat, list]) => (
        <div key={cat}>
          <div style={{fontSize:11,fontWeight:700,letterSpacing:2,color:'var(--text-mute)',margin:'4px 0 8px'}}>
            {CATEGORY_LABEL[cat] || cat.toUpperCase()}
          </div>
          {list.map(f => <FeedSection key={f.id} feed={f} />)}
        </div>
      ))}
    </div>
  );
}
