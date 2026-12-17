# CSRMFC AI — BLUF Sales Brief
**BIS3 Defense · UEI ZJ4MRJGQD9Q5 · CAGE 9HSD3**
**SDVOSB · VOSB · WOSB (triple set-aside)**
**AWS GovCloud · DFARS · FedRAMP-aligned**

---

## BLUF

**CSRMFC AI is DoD-native compliance automation for Defense Industrial Base companies pursuing CMMC Level 2.** Built on AWS GovCloud, FIPS 140-3 validated endpoints, phishing-resistant passkey authentication. Designed by a career DoD cybersecurity engineer. Priced for SMB DIB contractors ($500-$5,000/month) — not enterprise GRC budgets.

**Three ways to buy:**
1. **CMMC L2 Readiness Assessment** — $15-25K engagement, 4-6 weeks, you leave with a prioritized POA&M, a draft SSP, and a cost estimate to close gaps
2. **FIPS Compliance Scanner** — $500-1,000/month SaaS; scan your AWS GovCloud account continuously, get POA&M-ready findings mapped to NIST SP 800-53 Rev 5
3. **CSRMFC AI Platform** — $2,000-5,000/month SaaS; SSP + POA&M + framework mapping across NIST 800-53/171, CMMC L2, CSF 2.0 with OSCAL output

---

## WHO BIS3 DEFENSE IS

- **Fredrick Ballard (CTO, 49%)** — 18 years DoD cybersecurity; DoD program cybersecurity at a prime contractor; USAF AOC engineering tech lead (Qatar, Germany, 19 AOC sites) at Raytheon; Army DCO at Buffalo Group; CISSP, CASP+, CEH; MS Cybersecurity (WGU); SANS LDR551 in progress
- **Sandra Ballard (CEO, 51%)** — 100% P&T disabled veteran, retired USAF MSgt (Law Office Superintendent); civilian AF employment; cybersecurity degree in progress at Collin College
- **Company status:** CA LLC, registered SAM.gov, VetCert thru Nov 2027, principal office Plano TX

**Why this matters:** when a DIB SMB hires BIS3, they get a vendor whose principals have carried actual DoD ATOs across major DoD program, AOC, and Army DCO work. Not a GRC generalist. Not a startup with no DoD experience.

---

## THE PROBLEM WE SOLVE

DIB SMBs (companies NAICS 336413, 336412, 334511, 332710, 336414, 541712, 541330, 541715 — ~220,000 nationally) must achieve CMMC Level 2 to retain DoD contracts under DFARS 252.204-7012 and 252.204-7021. Most have:

- No in-house compliance staff
- No AWS GovCloud experience
- No OSCAL output capability
- Vanta/Drata tooling built for SOC 2/ISO — not NIST 800-171/CMMC
- A choice between hiring $200K+ GRC leads or paying $100K+ to Big 4 for one-time assessment

**CSRMFC AI is built for them specifically.** Pricing, workflow, and controls content all match the CMMC L2 buyer, not the Fortune 500 enterprise.

---

## OFFER 1: CMMC L2 READINESS ASSESSMENT (Services, $15-25K)

**You get:**
- 4-6 week engagement delivered by Fredrick (CTO) with SANS-trained execution
- Current-state gap analysis against all 110 NIST SP 800-171 Rev 2 controls (CMMC L2 baseline)
- Prioritized POA&M with remediation cost estimates
- Draft SSP structured for your C3PAO assessment
- 90 days of post-delivery support (clarifying questions, assessor briefing)
- Optional: evidence upload into CSRMFC AI platform for continuous tracking (included at assessment tier)

**You need this if:**
- You hold or pursue DoD contracts with CUI
- Your prime contractor is pressuring you on CMMC L2 timing
- You've tried Vanta/Drata and found it doesn't speak NIST 800-171 natively
- You don't have budget for a $100K+ Big 4 engagement

**Timeline:** First engagements booking Q1 2027. Discovery call → scoping → SOW → kickoff.

---

## OFFER 2: FIPS COMPLIANCE SCANNER (Wedge SaaS, $500-1,000/month)

**What it does:**
- Continuously scans your AWS GovCloud account for FIPS 140-3 compliance drift
- Checks Lambda `AWS_USE_FIPS_ENDPOINT` env vars across all functions
- Validates KMS key policies (customer-managed vs AWS-managed, rotation enabled)
- Verifies RDS encryption at rest + SSL enforcement in transit
- Audits S3 bucket encryption + bucket-policy TLS enforcement
- Checks API Gateway TLS policy (TLS 1.2+ minimum)
- Outputs POA&M-ready findings mapped to NIST SP 800-53 SC-13, SC-8, SC-28

**You get:**
- Weekly scan reports (JSON, HTML, Markdown)
- POA&M-ready draft entries for each finding
- Historical trend data (drift over time)
- Read-only cross-account IAM role — no customer install, 15-min onboarding

**Pricing:**
- Starter: $500/month — single AWS account, weekly scans
- Pro: $1,000/month — up to 5 AWS accounts, daily scans, API access

**Launch:** Pilots starting Jan 2027, general availability Mar 2027.

---

## OFFER 3: CSRMFC AI PLATFORM (Full compliance automation, $2,000-5,000/month)

**What it does:**
- System Security Plan (SSP) authoring with structured controls catalog
- Plan of Action & Milestones (POA&M) lifecycle management
- Evidence collection and mapping to controls
- OSCAL v1.1.3 output for SSP, POA&M, Component Definitions
- Framework cross-mapping: NIST 800-53 Rev 5 ↔ 800-171 ↔ CMMC L2 ↔ CSF 2.0
- "Implement once, evidence everywhere" — one control implementation satisfies mapped controls across frameworks
- Phishing-resistant authentication (passkey/WebAuthn) native
- Multi-tenant on AWS GovCloud with FIPS 140-3 endpoints

**You get:**
- Pro: $2,000/month — 1 framework, 5 users, SSP + POA&M + OSCAL export
- Team: $3,500/month — 3 frameworks, 15 users, framework cross-mapping
- Enterprise: $5,000/month — unlimited frameworks + users, dedicated success contact

**Launch:** Design-partner tier open Q2 2027, general availability Q4 2027.

---

## WHY US OVER VANTA / DRATA / SECUREFRAME

| | Vanta / Drata / Secureframe | CSRMFC AI |
|---|---|---|
| **Primary frameworks** | SOC 2, ISO 27001 | NIST 800-53/171, CMMC L2, CSF 2.0 |
| **Hosting** | Commercial AWS / Azure | AWS GovCloud (DFARS boundary) |
| **FIPS 140-3** | Not advertised | Endpoint-enforced, Lambda-level |
| **OSCAL output** | Not supported | Native (v1.1.3) |
| **Auth** | Password + TOTP | Passkey/WebAuthn (phishing-resistant) |
| **Pricing** | $15-50K/yr | $500-5,000/mo ($6-60K/yr) |
| **Buyer** | SaaS co pursuing SOC 2 | DIB SMB pursuing CMMC L2 |
| **Set-asides** | None | SDVOSB + VOSB + WOSB |

---

## WHY US OVER BIG 4 / DEFENSE CONSULTANCIES (Booz Allen, SAIC, Leidos)

- They charge $100K+ for a one-time CMMC readiness assessment. We charge $15-25K.
- They don't leave you a tool. We can leave you continuous compliance tooling.
- They can't do the work fast. We can because we built the tooling.
- We qualify for triple set-aside subcontracting credit to primes under FAR 52.219-9.

---

## HOW TO BUY

**Services (Offer 1):** Email `fredrick@bis3defense.com` to schedule a 30-min discovery call. Standard MSA + SOW, net-30 payment terms, 50% at kickoff.

**Scanner (Offer 2):** Pilot slots opening Jan 2027. Self-serve onboarding Q2 2027 at `scanner.csrmfc.com`.

**Platform (Offer 3):** Design-partner tier opening Q2 2027 — 5 early customers get platform access at $1,000/mo + direct feature input. Email for design-partner slot.

**Contract vehicles:**
- Direct commercial MSA
- Prime subcontract under FAR 52.219-9 (triple set-aside credit)
- GSA MAS (pursuing — available Q3 2027)

---

## PROOF POINTS

- AWS GovCloud account 615978631048, production infrastructure live
- 19 Lambdas enforcing FIPS 140-3 endpoints (CMVP cert #4631)
- Passkey authentication live end-to-end on YubiKey + platform authenticators
- Internal SSP for BIS3 Defense itself passing NIST 800-53 Rev 5 moderate baseline (we are our first customer)
- eMASS POA&Ms open and tracked for application-layer FIPS gaps (demonstrating real compliance hygiene)
- Prime-contractor DoD program engineering experience (CTO)
- USAF AOC engineering tech lead experience across 19 sites (CTO)

---

## CONTACT

**Fredrick Ballard, CTO** · fredrick@bis3defense.com · [LinkedIn]
**Sandra Ballard, CEO** · sandra@bis3defense.com
**BIS3 Defense** · 2100 Legacy Drive, Apt 206, Plano TX 75023
**Web:** app.csrmfc.com · csrmfc.com · csrmfc.com
**SAM.gov:** UEI ZJ4MRJGQD9Q5 · CAGE 9HSD3

---

*This brief is a BLUF — Bottom Line Up Front — summary intended for DIB SMB procurement, prime SBLO conversations, and government sponsor discovery calls. For a technical deep-dive, request the capabilities deck. For engagement scoping, request a discovery call.*
