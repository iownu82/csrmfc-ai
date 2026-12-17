/**
 * CSRMFC AI — Security Updates DEMO fixtures (sales demo / dev only)
 *
 * Fictional advisories with made-up IDs (e.g. CVE-2026-1234) shown in the
 * Security Updates feed during demos. NOT real NVD / CISA KEV / DISA records.
 *
 * Production builds alias this module to updatesFeedFixtures.stub.js
 * (vite.config.js); deploy-frontend greps dist/ to enforce it.
 */

export const DEMO_UPDATES = [
  {id:'CVE-2026-1234',source:'NIST NVD',cat:'CVE',sev:'CRITICAL',cvss:9.8,date:'2026-04-05',transferred:false,
   title:'Windows NTLM Authentication Remote Code Execution',
   desc:'Critical NTLM vulnerability allows unauthenticated RCE on domain controllers. Patch immediately.'},
  {id:'IAVA-2026-A-0041',source:'DISA IAVA',cat:'IAVA',sev:'HIGH',cvss:8.6,date:'2026-04-04',transferred:false,
   title:'Cisco IOS XE Web UI Privilege Escalation',
   desc:'Cisco IOS XE Web UI allows authenticated remote attacker to gain root via privilege escalation.'},
  {id:'KEV-2026-0312',source:'CISA KEV',cat:'KEV',sev:'CRITICAL',cvss:9.3,date:'2026-04-03',transferred:false,
   title:'Palo Alto PAN-OS Authentication Bypass — Actively Exploited',
   desc:'PAN-OS auth bypass is being actively exploited. CISA mandates federal remediation within 3 days.'},
  {id:'STIG-V-254478',source:'DISA STIG',cat:'STIG_UPDATE',sev:'HIGH',cvss:null,date:'2026-04-02',transferred:true,
   title:'Windows Server 2022 STIG V2R1 — 12 Updated Controls',
   desc:'DISA released WS2022 STIG V2R1 with 12 updated controls including SMB signing and FIPS enforcement.'},
  {id:'CMMC-UPD-02',source:'CMMC AB',cat:'POLICY',sev:'MEDIUM',cvss:null,date:'2026-04-01',transferred:false,
   title:'CMMC Assessment Guide v2.2 Released',
   desc:'Updated scoring methodology for AC.2.006 and IA.3.083. All L2 assessments after June 2026 must use v2.2.'},
  {id:'CNSSI-2026-01',source:'CNSSI',cat:'CNSSI',sev:'HIGH',cvss:null,date:'2026-04-05',transferred:false,
   title:'CNSSI 1253 Rev 3 — NSS Security Categorization Update',
   desc:'Updated NSS overlay controls for MODERATE-HIGH systems. New requirements for SC-28(1) hardware encryption and IA-3 machine authentication affecting National Security Systems.'},
  {id:'JSIG-2026-02',source:'JSIG',cat:'JSIG',sev:'HIGH',cvss:null,date:'2026-04-03',transferred:false,
   title:'JSIG Rev 4 Errata — SAP Audit Requirements Updated',
   desc:'Updated audit requirements for Special Access Programs. AU-2 event logging now requires CAC thumbprint in all privileged action records. Effective immediately for all SAP information systems.'},
  {id:'CSRMC-2026-01',source:'DoD CIO',cat:'POLICY',sev:'INFO',cvss:null,date:'2026-03-28',transferred:false,
   title:'CSRMC Phase 2 Build Guidance Released',
   desc:'DoD CIO released Phase 2 implementation guidance outlining DevSecOps pipeline and continuous monitoring specs.'},
];

export const DEMO_LAST_POLLED = '2026-04-06 08:00 UTC';
