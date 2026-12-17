/**
 * CSRMFC AI — Evidence Tracker DEMO fixtures (sales demo / dev only)
 *
 * Ten fictional evidence records (scan files, STIG checklists, policies,
 * logs) for demos. NOT real evidence.
 *
 * Production builds alias this module to evidenceTrackerFixtures.stub.js
 * (vite.config.js); deploy-frontend greps dist/ to enforce it.
 */

export const DEMO_EVIDENCE = [
  { id:"E001", name:"ACAS_Scan_2025-03-15.nessus", type:"scan", controls:["RA-5","SI-2","CM-6"], uploadedBy:"SA", uploadDate:"2025-03-15", size:"4.2 MB", cui:"none", notes:"Weekly authenticated scan — 23 hosts. 0 CAT I, 3 CAT II, 12 CAT III. See POAM-002 and POAM-008 for open items.", hash:"sha256:a4f8e2c1b9d3..." },
  { id:"E002", name:"Windows11_STIG_Checklist_v2.xlsx", type:"stig", controls:["CM-6","CM-2","AC-3"], uploadedBy:"ISSO", uploadDate:"2025-03-01", size:"1.1 MB", cui:"none", notes:"STIG compliance check for all WS endpoints. 94% compliant. 3 open findings.", hash:"sha256:b7d2a1f4c8e9..." },
  { id:"E003", name:"AD_Account_Audit_Q1_2025.csv", type:"config", controls:["AC-2","AC-2(3)","AC-6"], uploadedBy:"SA", uploadDate:"2025-03-20", size:"0.3 MB", cui:"cui", notes:"Quarterly account review. 147 active users, 0 inactive >30 days, 12 privileged accounts all verified.", hash:"sha256:c1e9d8b3a7f2..." },
  { id:"E004", name:"GPO_PasswordPolicy_Screenshot.png", type:"screenshot", controls:["IA-5","IA-5(1)","AC-7"], uploadedBy:"ISSO", uploadDate:"2025-02-10", size:"0.4 MB", cui:"none", notes:"GPO enforcing 15-char minimum, complexity, 60-day max age, 24-password history. Captured from GPMC.", hash:"sha256:d4a2c7e1b8f3..." },
  { id:"E005", name:"Incident_Response_Plan_v3.2.pdf", type:"policy", controls:["IR-8","IR-4","IR-6"], uploadedBy:"ISSO", uploadDate:"2025-01-15", size:"2.8 MB", cui:"fouo", notes:"Approved IRP v3.2. Approved by ISSM 2025-01-15. Includes DFARS 72-hour reporting procedures.", hash:"sha256:e8f3b1a9d2c7..." },
  { id:"E006", name:"CrowdStrike_Detections_March2025.pdf", type:"log", controls:["SI-4","IR-5","AU-6"], uploadedBy:"ISSO", uploadDate:"2025-03-31", size:"1.7 MB", cui:"none", notes:"March 2025 monthly detection report. 3 detections, 0 escalated to incident. All resolved.", hash:"sha256:f2c8a4e7b1d3..." },
  { id:"E007", name:"SCA_Interview_Notes_2025-03-10.docx", type:"interview", controls:["CA-2","CA-2(1)"], uploadedBy:"ISSO", uploadDate:"2025-03-10", size:"0.2 MB", cui:"cui", notes:"Interview notes from SCA kick-off. Topics: boundary, data flows, CM process, IR capability.", hash:"sha256:a9d3f7c2e8b4..." },
  { id:"E008", name:"PaloAlto_Firewall_Rules_Export.xml", type:"config", controls:["SC-7","SC-7(5)","AC-4"], uploadedBy:"NA", uploadDate:"2025-02-28", size:"0.9 MB", cui:"none", notes:"Panorama policy export. All rules documented. Deny-all default verified.", hash:"sha256:b1e4a8c3f7d2..." },
  { id:"E009", name:"Security_Awareness_Training_Completion_Q1.xlsx", type:"cert", controls:["AT-2","AT-4"], uploadedBy:"ISSO", uploadDate:"2025-03-31", size:"0.1 MB", cui:"none", notes:"Q1 2025 training completion report. 98% completion rate. 3 accounts suspended pending completion.", hash:"sha256:c7f2d8b4a1e9..." },
  { id:"E010", name:"Splunk_AuditLog_Review_March2025.pdf", type:"log", controls:["AU-6","AU-6(1)","SI-4"], uploadedBy:"ISSO", uploadDate:"2025-03-31", size:"3.1 MB", cui:"none", notes:"Monthly audit log review documentation. No anomalies detected. Weekly review sign-offs included.", hash:"sha256:d3a9e1c8f4b7..." },
];
