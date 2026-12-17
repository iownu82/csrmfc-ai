/**
 * CSRMFC AI — Self-Assessment DEMO fixtures (sales demo / dev only)
 *
 * A fictional, pre-filled 800-53 assessment (statuses, statements, evidence
 * file names, POA&M refs, "J. Doe (ISSO)") for demos. NOT a real assessment.
 *
 * Production builds alias this module to selfAssessmentFixtures.stub.js
 * (vite.config.js): every control starts "Not Assessed".
 * deploy-frontend greps dist/ to enforce it.
 */

// TEMPLATES are the component's statement templates (product content).
export function buildDemoAssessments(TEMPLATES) {
  return {
  "AC-1":  { status:"Inherited",       statement:"Inherited from organizational-level policy maintained by the ISSM. See [ORG] Access Control Policy v2.3, dated [DATE].", evidence:["AC-Policy-v2.3.pdf"], poam:null, stigLinks:[], lastUpdated:"2025-03-15", updatedBy:"J. Doe (ISSO)" },
  "AC-2":  { status:"Implemented",     statement:TEMPLATES["AC-2"], evidence:["AD-Account-Audit-Q1-2025.xlsx","Account-Mgmt-SOP.pdf"], poam:null, stigLinks:["V-253263"], lastUpdated:"2025-03-20", updatedBy:"J. Doe (ISSO)" },
  "AC-3":  { status:"Implemented",     statement:"Access enforcement is implemented through RBAC in Active Directory. File system NTFS permissions are configured to enforce least privilege. Database access controls restrict access to authorized roles only.", evidence:["RBAC-Matrix.xlsx"], poam:null, stigLinks:[], lastUpdated:"2025-03-18", updatedBy:"J. Doe (ISSO)" },
  "AC-6":  { status:"Partial",         statement:TEMPLATES["AC-6"], evidence:["Admin-Account-Audit.xlsx"], poam:"POAM-014", stigLinks:["V-220706"], lastUpdated:"2025-03-22", updatedBy:"J. Doe (ISSO)" },
  "AC-7":  { status:"Implemented",     statement:"Account lockout is configured via GPO: 5 invalid attempts → 15-minute lockout. CAC authentication limits are enforced by DoD PKI infrastructure.", evidence:["GPO-Lockout-Config.png"], poam:null, stigLinks:["V-220708"], lastUpdated:"2025-03-19", updatedBy:"J. Doe (ISSO)" },
  "AC-11": { status:"Not Implemented", statement:"", evidence:[], poam:"POAM-015", stigLinks:["V-220711"], lastUpdated:"2025-03-10", updatedBy:"J. Doe (ISSO)" },
  "AC-17": { status:"Inherited",       statement:"Remote access policy inherited from DoD Enterprise Remote Access Service. VPN connectivity provided through DoD-approved solution.", evidence:[], poam:null, stigLinks:[], lastUpdated:"2025-02-28", updatedBy:"J. Doe (ISSO)" },
  "AU-2":  { status:"Implemented",     statement:TEMPLATES["AU-2"], evidence:["SIEM-Config.pdf","Audit-Policy-GPO.png"], poam:null, stigLinks:[], lastUpdated:"2025-03-21", updatedBy:"J. Doe (ISSO)" },
  "AU-3":  { status:"Implemented",     statement:"Audit records include: date/time, event type, user/subject identity, outcome, and source IP. Windows Event Forwarding (WEF) sends events to Splunk within 5 minutes.", evidence:["WEF-Config.xml"], poam:null, stigLinks:[], lastUpdated:"2025-03-21", updatedBy:"J. Doe (ISSO)" },
  "AU-6":  { status:"Partial",         statement:"Audit records are reviewed via Splunk dashboards. Automated alerting is configured for high-priority events. Full review of all logs is not yet implemented.", evidence:["Splunk-Dashboard.png"], poam:"POAM-016", stigLinks:[], lastUpdated:"2025-03-22", updatedBy:"J. Doe (ISSO)" },
  "AU-9":  { status:"Implemented",     statement:"Audit logs are forwarded to Splunk within 5 minutes and protected from modification by unprivileged users. Log integrity is verified via SHA-256 hashing.", evidence:["Splunk-Integrity-Config.pdf"], poam:null, stigLinks:[], lastUpdated:"2025-03-18", updatedBy:"J. Doe (ISSO)" },
  "AU-11": { status:"Implemented",     statement:"Audit records are retained for 3 years in compliance with NARA requirements. Online retention is 1 year in Splunk; archived to encrypted S3 for 2 additional years.", evidence:["Retention-Policy.pdf"], poam:null, stigLinks:[], lastUpdated:"2025-03-15", updatedBy:"J. Doe (ISSO)" },
  "AU-12": { status:"Partial",         statement:"Audit record generation is implemented for Windows systems via GPO and for Linux via auditd. Network devices are not yet fully configured for syslog forwarding.", evidence:["Auditd-Config.txt"], poam:"POAM-017", stigLinks:["RHEL-09-020040"], lastUpdated:"2025-03-20", updatedBy:"J. Doe (ISSO)" },
  "CA-2":  { status:"Not Assessed",    statement:"", evidence:[], poam:null, stigLinks:[], lastUpdated:"", updatedBy:"" },
  "CA-5":  { status:"Implemented",     statement:"The POAM for this system is maintained in CSRMFC AI and reviewed/updated monthly by the ISSO. The ISSM reviews the POAM quarterly. The AO is notified of significant changes within 5 business days.", evidence:["POAM-Current.xlsx"], poam:null, stigLinks:[], lastUpdated:"2025-03-22", updatedBy:"J. Doe (ISSO)" },
  "CA-6":  { status:"Inherited",       statement:"System authorization authority is delegated by the DoD Component AO. The current ATO was granted [DATE] and expires [DATE]. The AO designation letter is on file.", evidence:["ATO-Letter.pdf"], poam:null, stigLinks:[], lastUpdated:"2025-01-15", updatedBy:"J. Doe (ISSO)" },
  "CA-7":  { status:"Partial",         statement:TEMPLATES["CA-7"], evidence:["ConMon-Plan.pdf"], poam:"POAM-018", stigLinks:[], lastUpdated:"2025-03-22", updatedBy:"J. Doe (ISSO)" },
  "IA-2":  { status:"Implemented",     statement:TEMPLATES["IA-2"], evidence:["CAC-Auth-Config.pdf","MFA-Policy.pdf"], poam:null, stigLinks:[], lastUpdated:"2025-03-20", updatedBy:"J. Doe (ISSO)" },
  "RA-5":  { status:"Implemented",     statement:TEMPLATES["RA-5"], evidence:["ACAS-Schedule.pdf","Scan-Report-Mar2025.pdf"], poam:null, stigLinks:[], lastUpdated:"2025-03-22", updatedBy:"J. Doe (ISSO)" },
  "SC-7":  { status:"Implemented",     statement:TEMPLATES["SC-7"], evidence:["Firewall-Rules.pdf","Network-Diagram.vsdx"], poam:null, stigLinks:[], lastUpdated:"2025-03-19", updatedBy:"J. Doe (ISSO)" },
  "SC-13": { status:"Not Implemented", statement:"", evidence:[], poam:"POAM-019", stigLinks:["V-254239"], lastUpdated:"2025-03-10", updatedBy:"J. Doe (ISSO)" },
  "SC-28": { status:"Partial",         statement:"Data at rest encryption is implemented for databases using TDE and for workstations using BitLocker. Server EBS volumes are not yet encrypted.", evidence:["BitLocker-Policy.pdf"], poam:"POAM-020", stigLinks:[], lastUpdated:"2025-03-21", updatedBy:"J. Doe (ISSO)" },
  "SI-2":  { status:"Implemented",     statement:"Flaw remediation is managed through ACAS vulnerability scanning and WSUS/SCCM for patch management. Critical patches are applied within 30 days; High within 90 days. Patch compliance is reviewed by the ISSO weekly.", evidence:["Patch-Compliance-Report.xlsx"], poam:null, stigLinks:[], lastUpdated:"2025-03-20", updatedBy:"J. Doe (ISSO)" },
  "SI-3":  { status:"Implemented",     statement:TEMPLATES["SI-3"], evidence:["HBSS-Config.pdf","ENS-Policy.pdf"], poam:null, stigLinks:[], lastUpdated:"2025-03-18", updatedBy:"J. Doe (ISSO)" },
};
}
