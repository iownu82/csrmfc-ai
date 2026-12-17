/**
 * CSRMFC AI — Dashboard DEMO fixtures (sales demo / dev only)
 *
 * Fabricated results for the Security Dashboard (UnifiedDashboard) and the
 * Multi-Framework posture dashboard: tool-feed status, findings on fictional
 * *.acme.mil hosts, coverage scores, framework scores, SPRS score, CMMC
 * readiness, CSRMC phase scores and cross-map implementation status.
 * NOT real assessment data.
 *
 * Production builds (no VITE_DEMO_MODE=1) alias this module to
 * dashboardFixtures.stub.js via vite.config.js, so none of this ships in the
 * customer bundle. deploy-frontend greps dist/ to enforce it.
 */

// ── Security Dashboard (UnifiedDashboard) ──────────────────────────────────
export const DEMO_SOURCE_STATUS = {
  TENABLE_ACAS:   { status:"connected", last_sync:"4 min ago", findings:47, critical:3 },
  CROWDSTRIKE:    { status:"connected", last_sync:"2 min ago", findings:12, critical:1 },
  TRELLIX_HBSS:   { status:"connected", last_sync:"8 min ago", findings:8, critical:0 },
  DEFENDER_MDE:   { status:"connected", last_sync:"6 min ago", findings:19, critical:2 },
  STIG_SCAP:      { status:"connected", last_sync:"1 hr ago", findings:34, critical:4 },
  AWS_SECURITYHUB:{ status:"connected", last_sync:"1 min ago", findings:22, critical:2 },
  SPLUNK_SIEM:    { status:"warning", last_sync:"3 hrs ago", findings:6, critical:0 },
  NETWORK_SCAN:   { status:"pending", last_sync:"Not run", findings:0, critical:0 },
};

export const DEMO_FINDINGS = [
  { id:"F-001", source:"TENABLE_ACAS",    control:"RA-5",    severity:"CRITICAL", title:"CVE-2024-21413 - Microsoft Outlook RCE",            asset:"WIN-DC01.acme.mil",       cve:"CVE-2024-21413", time:"2h ago"  },
  { id:"F-002", source:"STIG_SCAP",       control:"CM-6",    severity:"CRITICAL", title:"V-253263: Windows Defender Credential Guard off",    asset:"WIN-WS001.acme.mil",      cve:"",               time:"1h ago"  },
  { id:"F-003", source:"AWS_SECURITYHUB", control:"SC-7",    severity:"CRITICAL", title:"Security group allows unrestricted inbound 0.0.0.0", asset:"sg-0abc123456",           cve:"",               time:"5m ago"  },
  { id:"F-004", source:"CROWDSTRIKE",     control:"IR-6",    severity:"CRITICAL", title:"Threat Detection: Credential Access - LSASS Dump",  asset:"WIN-ADMIN01.acme.mil",    cve:"",               time:"12m ago" },
  { id:"F-005", source:"DEFENDER_MDE",    control:"SI-3",    severity:"CRITICAL", title:"Ransomware behavior blocked on endpoint",            asset:"WIN-WS034.acme.mil",      cve:"",               time:"35m ago" },
  { id:"F-006", source:"TENABLE_ACAS",    control:"SI-2",    severity:"HIGH",     title:"CVE-2024-38213 - Windows SmartScreen bypass",       asset:"WIN-WS012.acme.mil",      cve:"CVE-2024-38213", time:"4h ago"  },
  { id:"F-007", source:"STIG_SCAP",       control:"AC-2",    severity:"HIGH",     title:"V-220708: Local Guest account enabled",              asset:"WIN-WS002.acme.mil",      cve:"",               time:"1h ago"  },
  { id:"F-008", source:"STIG_SCAP",       control:"SC-13",   severity:"HIGH",     title:"V-254239: RHEL FIPS mode not enabled",               asset:"RHEL-APP01.acme.mil",     cve:"",               time:"1h ago"  },
  { id:"F-009", source:"AWS_SECURITYHUB", control:"SC-28",   severity:"HIGH",     title:"EBS volume not encrypted at rest",                   asset:"vol-0def789012345",       cve:"",               time:"5m ago"  },
  { id:"F-010", source:"CROWDSTRIKE",     control:"RA-5",    severity:"HIGH",     title:"CVE-2024-6387 - OpenSSH RegreSSHion",                asset:"RHEL-APP02.acme.mil",     cve:"CVE-2024-6387",  time:"20m ago" },
  { id:"F-011", source:"TRELLIX_HBSS",    control:"SI-3",    severity:"HIGH",     title:"Malware signature DAT file out of date (>7 days)",   asset:"WIN-WS045.acme.mil",      cve:"",               time:"8m ago"  },
  { id:"F-012", source:"DEFENDER_MDE",    control:"RA-5",    severity:"HIGH",     title:"CVE-2024-43491 - Windows Update RCE",                asset:"WIN-SERVER02.acme.mil",   cve:"CVE-2024-43491", time:"6m ago"  },
  { id:"F-013", source:"TENABLE_ACAS",    control:"CM-7",    severity:"MEDIUM",   title:"Telnet service enabled on host",                     asset:"WIN-WS023.acme.mil",      cve:"",               time:"4h ago"  },
  { id:"F-014", source:"STIG_SCAP",       control:"AU-2",    severity:"MEDIUM",   title:"V-220706: Audit logging for Logon/Logoff disabled",  asset:"WIN-WS003.acme.mil",      cve:"",               time:"1h ago"  },
  { id:"F-015", source:"AWS_SECURITYHUB", control:"IA-2",    severity:"HIGH",     title:"IAM user with console access has no MFA",            asset:"gap-user-no-mfa",         cve:"",               time:"5m ago"  },
  { id:"F-016", source:"SPLUNK_SIEM",     control:"AU-6",    severity:"MEDIUM",   title:"Anomalous authentication failures (>50 in 1hr)",     asset:"AUTH-SVCS.acme.mil",      cve:"",               time:"3h ago"  },
  { id:"F-017", source:"TENABLE_ACAS",    control:"RA-5",    severity:"MEDIUM",   title:"CVE-2024-20399 - Cisco IOS XE auth bypass",         asset:"RTR-CORE-01.acme.mil",    cve:"CVE-2024-20399", time:"4h ago"  },
  { id:"F-018", source:"STIG_SCAP",       control:"IA-5",    severity:"MEDIUM",   title:"V-220709: Windows password complexity not enforced",  asset:"WIN-WS004.acme.mil",      cve:"",               time:"1h ago"  },
];

export const DEMO_COVERAGE_SCORES = { AC:72, AU:85, CA:45, CM:68, IA:76, IR:62, RA:78, SC:71, SI:80 };

// ── Multi-Framework posture dashboard ──────────────────────────────────────
export const DEMO_FRAMEWORK_SCORES = {
  n800_53:  { score:83, compliant:44, total:52, trend:"+3% ↑"  },
  n800_171: { score:79, compliant:32, total:41, trend:"+2% ↑"  },
  cmmc_l1:  { score:94, compliant:16, total:17, trend:"0%"   },
  cmmc_l2:  { score:78, compliant:86, total:110,trend:"+5% ↑"  },
  cmmc_l3:  { score:52, compliant:70, total:134,trend:"+1% ↑"  },
  csrmc:    { score:69, compliant:null,total:null,trend:"+8%" },
};

export const DEMO_RADAR = [
  { subject:"AC",  A:83, B:80, fullMark:100 },
  { subject:"AU",  A:75, B:72, fullMark:100 },
  { subject:"CA",  A:65, B:60, fullMark:100 },
  { subject:"CM",  A:70, B:68, fullMark:100 },
  { subject:"IA",  A:90, B:85, fullMark:100 },
  { subject:"IR",  A:88, B:85, fullMark:100 },
  { subject:"RA",  A:82, B:79, fullMark:100 },
  { subject:"SC",  A:78, B:75, fullMark:100 },
  { subject:"SI",  A:88, B:83, fullMark:100 },
];

export const DEMO_SPRS_SCORE = 96;

export const DEMO_CMMC_READINESS = { l1:94, l2:78, l3:52 };

export const DEMO_CSRMC_PHASE_SCORES = { P1:72, P2:68, P3:81, P4:65, P5:58 };

export const DEMO_CROSSMAP_STATUS = {
  "AC-3": "Implemented",
  "IA-2": "Implemented",
  "RA-5": "Implemented",
  "SC-7": "Implemented",
  "SI-3": "Implemented",
  "IR-6": "Implemented",
  "SC-13": "Not Implemented",
  "CA-7": "Partial",
  "AU-2": "Partial",
  "CM-6": "Partial",
};
