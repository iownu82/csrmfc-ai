// src/components/CUIBanner.jsx
//
// DoDI 5200.48 — CUI Marking Banner (N-L-2).
//
// Renders the classification banner required by Controlled Unclassified
// Information policy at the top and bottom of every authenticated view.
// The CSRMFC AI platform handles POA&M evidence, system assessments, and
// audit records that often inherit a CUI classification from the systems
// they describe; carrying the marking in-band satisfies CM-6 configuration
// settings and AC-16 security-attribute binding.
//
// Behavior:
//   - Reads classification from tenant config (prop `level`), defaults to
//     "CUI" because this is the posture a FedRAMP High / IL4-5 workload
//     starts from. An operator with a lower classification mission can
//     override via per-tenant settings (not wired here; see follow-up).
//   - Fixed position top + bottom per 32 CFR § 2002.20 guidance (banner
//     visible without scrolling).
//   - Does not trap focus or accept clicks; purely informational overlay
//     above the normal viewport (z-index 9999).
//   - Supports level="UNCLASS" to hide (for a demo build that handles
//     only synthetic data).
//
// References:
//   DoDI 5200.48 §2.6 Marking of CUI
//   DoDM 5200.01 Vol 4, Encl 3
//   NIST SP 800-172 3.8.1, 3.8.2 (CUI protection)
//   NARA 32 CFR Part 2002 (CUI Marking standard)
//
// Visual: FOUO-style yellow with dark text. Overridable via theme.
// Deliberately NOT blue (would blend with navigation on light themes).

import React from 'react';

// DoDM 5200.01 Vol 2 / CUI Marking Handbook color standard:
//   UNCLASSIFIED  → Green  (#007A33)
//   CUI           → Purple (#502B85)  ← this app's posture
//   CONFIDENTIAL  → Blue
//   SECRET        → Red
//   TOP SECRET    → Orange
//   TS/SCI        → Yellow
// Yellow on a CUI banner would read as misclassification at 3PAO review;
// white text on deep purple is the correct, unambiguous DoD visual identity.
const LEVELS = {
  CUI: {
    text: 'CUI',
    full: 'CONTROLLED UNCLASSIFIED INFORMATION',
    bg: '#502B85',  // DoD CUI purple
    fg: '#FFFFFF',
  },
  FOUO: {
    // FOUO is a deprecated legacy marking that maps to CUI under the
    // current regime; use the CUI color so the visual identity is
    // consistent and not mistakable for another classification.
    text: 'FOUO',
    full: 'FOR OFFICIAL USE ONLY',
    bg: '#502B85',
    fg: '#FFFFFF',
  },
  // Intentionally no CLASSIFIED/SECRET/TS levels — this app is not approved
  // for classified data and the banner must never mislead about that.
  UNCLASS: null,
};

export default function CUIBanner({ level = 'CUI', position = 'both' }) {
  const spec = LEVELS[level];
  if (!spec) return null;

  const bar = {
    position: 'fixed',
    left: 0,
    right: 0,
    zIndex: 9999,
    background: spec.bg,
    color: spec.fg,
    textAlign: 'center',
    fontFamily: "'Courier New', monospace",
    fontWeight: 700,
    fontSize: '12px',
    letterSpacing: '0.1em',
    padding: '4px 8px',
    borderBottom: `1px solid ${spec.fg}`,
    borderTop: `1px solid ${spec.fg}`,
    pointerEvents: 'none', // never intercept clicks
    userSelect: 'none',
  };

  return (
    <>
      {(position === 'top' || position === 'both') && (
        <div
          role="status"
          aria-label={`Classification banner: ${spec.full}`}
          style={{ ...bar, top: 0 }}
        >
          {spec.full} ({spec.text})
        </div>
      )}
      {(position === 'bottom' || position === 'both') && (
        <div
          role="status"
          aria-label={`Classification banner: ${spec.full}`}
          style={{ ...bar, bottom: 0 }}
        >
          {spec.full} ({spec.text})
        </div>
      )}
    </>
  );
}

// Named export: banner height in px so parent layouts can add matching
// top/bottom padding and avoid content being hidden under the bar.
export const CUI_BANNER_HEIGHT_PX = 24;
