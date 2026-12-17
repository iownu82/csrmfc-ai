/**
 * CSRMFC AI — Approved Hardware / Software DEMO fixtures (sales demo / dev only)
 *
 * Sample ITR-approved inventory entries shown in demo builds. NOT a real
 * approved-products list. Shared by ApprovedHardware.jsx and
 * ApprovedSoftware.jsx.
 *
 * Production builds alias this module to approvedInventoryFixtures.stub.js
 * (vite.config.js); deploy-frontend greps dist/ to enforce it.
 */

export const DEMO_HW = [
  { id:'hw1', name:'Dell Precision 5560', cat:'Workstation', mfg:'Dell', model:'5560', status:'Approved', classification:'CUI', stigAvail:'Yes', itr:'ITR-001', approvedBy:'F. Ballard / ISSM', conditions:'', notes:'Standard ISSM/ISSO workstation' },
  { id:'hw2', name:'Cisco Catalyst 9300', cat:'Network Device', mfg:'Cisco', model:'C9300-48P', status:'Approved', classification:'CUI', stigAvail:'Yes', itr:'ITR-002', approvedBy:'F. Ballard / ISSM', conditions:'STIG applied prior to deployment', notes:'Core switch — apply STIG before production' },
  { id:'hw3', name:'YubiKey 5 NFC', cat:'Peripheral', mfg:'Yubico', model:'5 NFC', status:'Approved', classification:'Unclassified', stigAvail:'No', itr:'ITR-003', approvedBy:'F. Ballard / ISSM', conditions:'FIDO2 PIN required', notes:'Hardware MFA token — FIDO2 + PIN configured' },
];
export const DEMO_SW = [
  { id:'sw1', name:'Windows 10 Enterprise', cat:'Operating System', vendor:'Microsoft', version:'22H2', latestPatch:'KB5035845', status:'Approved', license:'Government', classification:'CUI', stigAvail:'Yes', stigBench:'Microsoft Windows 10 STIG V2R8', itr:'N/A', minorUpgrade:'Yes — auto approved', approvedBy:'F. Ballard / ISSM', notes:'Minor updates auto-approved · Major upgrade to Win11 requires ITR' },
  { id:'sw2', name:'Tenable Nessus Professional', cat:'Security Tool', vendor:'Tenable', version:'10.x', latestPatch:'10.7.4', status:'Approved', license:'Commercial', classification:'CUI', stigAvail:'Partial', stigBench:'', itr:'ITR-004', minorUpgrade:'Yes — auto approved', approvedBy:'F. Ballard / ISSM', notes:'ACAS scanner — required for pre/post scan ITR process' },
  { id:'sw3', name:'Microsoft Office 365', cat:'Office / Productivity', vendor:'Microsoft', version:'Current Channel', latestPatch:'Current', status:'Approved', license:'Government', classification:'CUI', stigAvail:'Yes', stigBench:'Microsoft Office 365 ProPlus STIG', itr:'N/A', minorUpgrade:'Yes — auto approved', approvedBy:'F. Ballard / ISSM', notes:'GCC tenant required for CUI data' },
];
