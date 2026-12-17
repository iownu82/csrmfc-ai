import { useEffect } from 'react';

const mono = { fontFamily:"'Courier New',monospace" };

// Previous implementation fetched RSS through a third-party proxy
// (api.rss2json.com) and sent headlines from the browser to a commercial AI
// API (api.anthropic.com). Both are data egress outside the GovCloud
// boundary and were removed. The feed returns once the backend fetcher
// (Lambda behind our API Gateway, read via apiClient) is in place.
//
// Browser code must only reach our own API and Cognito; deploy-frontend
// fails the build if a commercial-hosted endpoint appears in the bundle.
//
// NIST SP 800-53: SC-7 (boundary protection), AC-4 (information flow), SA-9.

const LEGACY_CACHE_KEY = 'rr_cyber_news_v2';

export default function CyberNewsFeed() {
  // Drop any cache written by the old browser-side fetcher.
  useEffect(() => { try { localStorage.removeItem(LEGACY_CACHE_KEY); } catch {} }, []);

  return (
    <div style={{padding:'20px 24px',maxWidth:860,...mono,color:'var(--text)'}}>
      <div style={{marginBottom:16}}>
        <div style={{fontSize:16,fontWeight:700,color:'var(--text)',letterSpacing:1,marginBottom:2}}>
          📡 CYBER INTELLIGENCE FEED
        </div>
      </div>
      <div role="status" style={{background:'var(--panel)',border:'1px solid var(--border)',borderRadius:6,
        padding:'18px 20px',fontSize:12,lineHeight:1.8}}>
        <div style={{fontWeight:700,color:'var(--text)',marginBottom:6}}>
          Threat intel feed temporarily unavailable, backend fetcher in development
        </div>
        <div style={{fontSize:11,color:'var(--text-mute)'}}>
          Feeds will be fetched server-side inside the GovCloud boundary and served through the CSRMFC AI API.
        </div>
      </div>
    </div>
  );
}
