/**
 * CSRMFC AI — ATO Package Generator DEMO fixtures (sales demo / dev only)
 *
 * A placeholder system profile and made-up posture scores (800-53 83%,
 * SPRS 96/110, 8 open POAMs, ...) shown in the ATO Package Generator
 * during demos. NOT a real system or assessment.
 *
 * Production builds alias this module to atoGeneratorFixtures.stub.js
 * (vite.config.js); deploy-frontend greps dist/ to enforce it.
 */

export const DEMO_SYSTEM_DATA = {
  system_name: "Example Mission System",
  system_type: "Major Application",
  impact_level: "IL4",
  authorization_status: "ATO",
  ao_name: "(Authorizing Official)",
  isso_name: "Current User (ISSO)",
  issm_name: "Sr. Technical SME (ISSM)",
  operating_environment: "AWS GovCloud + On-Prem",
  ato_expiration: "2026-09-15",
  org_name: "Example Defense Contractor",
  cage_code: "(CAGE code)",
  contract_numbers: ["(contract number)"],
  cmmc_level: "Level 3",
  c3pao_name: "TBD - DIBCAC (Government-led for L3)",
  assessment_date: new Date().toISOString().split("T")[0],
  scoping_boundary: "CUI processing environment including AWS GovCloud and on-premises program data systems",
  sprs_system_name: "Example Mission System",
  confidence_level: "High",
  assessor_name: "Current User / Authorized ISSM",
};

export const DEMO_POSTURE = {
  total_controls: 52, implemented: 44, partial: 5, not_impl: 3,
  open_poams: 8, critical_poams: 2, overdue_poams: 0,
  n800_53_score: 83, n800_171_score: 79, cmmc_l2_score: 78, cmmc_l3_score: 52, sprs_score: 96,
  stig_findings: { cat_i: 2, cat_ii: 12, cat_iii: 31 },
  last_acas_scan: "2025-04-01",
  last_stig_scan: "2025-03-28",
  ato_status: "ATO",
  csrmc_score: 69,
};
