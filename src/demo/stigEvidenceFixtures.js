/**
 * CSRMFC AI — STIG Evidence DEMO fixtures (sales demo / dev only)
 *
 * Fictional SysAdmin evidence submissions ("K. Thompson", "J. Martinez")
 * seeded into the STIG Evidence / STIG Review store in demo builds.
 * NOT real evidence.
 *
 * Production builds alias this module to stigEvidenceFixtures.stub.js
 * (vite.config.js): the store starts empty and nothing fake is written to
 * the user's browser storage. deploy-frontend greps dist/ to enforce it.
 */

export const DEMO_STIG_SUBMISSIONS = [
  {
    id:'SE-001', ruleId:'V-220706', vulnId:'V-220706',
    title:'Account lockout threshold must be 3 attempts',
    cat:'CAT I', family:'Windows Server 2022', status:'approved',
    submittedBy:'K. Thompson (SysAdmin)', submittedAt:'2026-04-08 14:32',
    notes:'Applied via Default Domain Policy GPO. RSOP confirms lockout threshold = 3.',
    hasScreenshot:false, approvedBy:'ISSO', approvedAt:'2026-04-08 15:45',
  },
  {
    id:'SE-002', ruleId:'V-254239', vulnId:'V-254239',
    title:'Minimum password length must be 14 characters',
    cat:'CAT II', family:'Windows Server 2022', status:'pending',
    submittedBy:'J. Martinez (SysAdmin)', submittedAt:'2026-04-09 08:14',
    notes:'Configured via Local Security Policy. Screenshot shows minimum password length set to 14.',
    hasScreenshot:true,
  },
  {
    id:'SE-003', ruleId:'V-254315', vulnId:'V-254315',
    title:'Windows Server must use FIPS-compliant algorithms',
    cat:'CAT II', family:'Windows Server 2022', status:'pending',
    submittedBy:'J. Martinez (SysAdmin)', submittedAt:'2026-04-09 09:18',
    notes:'Registry key: HKLM\\System\\CurrentControlSet\\Control\\Lsa\\FIPSAlgorithmPolicy\\Enabled = 1.',
    hasScreenshot:true,
  },
];
