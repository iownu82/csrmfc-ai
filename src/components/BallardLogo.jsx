import { useContext } from 'react';
import { ThemeContext } from '../theme.js';

const ARCS = [
  "M 38,24 A 14,14 0 0,1 33.37,34.40",
  "M 31.00,36.12 A 14,14 0 0,1 19.67,37.31",
  "M 17.00,36.12 A 14,14 0 0,1 10.31,26.91",
  "M 10.00,24.00 A 14,14 0 0,1 14.63,13.60",
  "M 17.00,11.88 A 14,14 0 0,1 28.33,10.69",
  "M 31.00,11.88 A 14,14 0 0,1 37.69,21.09",
];

// Brand mark — red ring stays constant, inner arcs follow theme for contrast.
export function IS3Mark({ size = 36 }) {
  const theme = useContext(ThemeContext);
  const isLight = theme === 'light';
  // Arcs: dark grey on light bg, light grey on dark bg
  const arcColor = isLight ? '#3A5878' : '#6b7f94';
  return (
    <svg viewBox="0 0 48 48" fill="none" width={size} height={size} style={{ flexShrink: 0, overflow: 'visible' }}>
      {[0, 1].map(i => (
        <circle key={i} cx="24" cy="24" r="22" stroke="#cc1a2e" strokeWidth="1.5" fill="none"
          style={{ transformBox: 'fill-box', transformOrigin: 'center',
                   animation: `rr-radar-expand 2.8s ease-out infinite ${i * 1.4}s` }} />
      ))}
      <circle cx="24" cy="24" r="22" stroke="#cc1a2e" strokeWidth="3" fill="none" />
      {ARCS.map((d, i) => (
        <path key={i} d={d} stroke={arcColor} strokeWidth="1.8" fill="none" strokeLinecap="round" />
      ))}
    </svg>
  );
}

export function SidebarLogo() {
  const theme = useContext(ThemeContext);
  const isLight = theme === 'light';
  // "RADAR" word: black on light bg, near-white on dark bg (per Fred's spec)
  const radarColor = isLight ? '#0A1525' : '#F0F8FF';
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: '12px', overflow: 'hidden' }}>
      <IS3Mark size={36} />
      <div style={{ display: 'flex', flexDirection: 'column', lineHeight: 1 }}>
        <span style={{ fontFamily: "'Courier New', monospace", fontSize: '18px',
                       fontWeight: 900, letterSpacing: '1.5px', lineHeight: 1, whiteSpace: 'nowrap' }}>
          <span style={{ color: radarColor }}>CSRMFC</span>
          <span style={{ color: '#cc1a2e' }}> AI</span>
        </span>
      </div>
    </div>
  );
}

export function LayerBadge({ layer, label }) {
  const theme = useContext(ThemeContext);
  const isLight = theme === 'light';
  return (
    <div style={{ padding: '10px 12px 3px', display: 'flex', alignItems: 'center', gap: '6px', marginTop: '4px' }}>
      <span style={{ fontFamily: 'monospace', fontSize: '9px', color: '#cc1a2e',
                     letterSpacing: '2px', fontWeight: 700 }}>{layer}</span>
      <div style={{ flex: 1, height: '1px', background: isLight ? '#C0D0E0' : '#1a2f42' }} />
      <span style={{ fontFamily: 'monospace', fontSize: '9px',
                     color: isLight ? '#3A5878' : '#4a7a99',
                     letterSpacing: '1px', textTransform: 'uppercase' }}>{label}</span>
    </div>
  );
}

export { SidebarLogo as BallardLogo };
