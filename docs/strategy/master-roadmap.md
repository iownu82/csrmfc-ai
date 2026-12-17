# CSRMFC AI — Master Roadmap
**Owner:** Fredrick Ballard, CTO · BIS3 Defense
**Updated:** 2026-12-11

## THE DEADLINE

**Dec 11, 2027 — "SHOPPING ACTIVE"**

By this date, BIS3 must be:
- Actively selling three packaged offers (service + wedge product + platform)
- Running a measurable sales pipeline (≥25 qualified prospects, ≥8 in active negotiation)
- Carrying ≥5 signed client contracts across the three offers
- Operating as a business that would stand on its own if any outside income stopped tomorrow

**Not "evaluating." Not "proving." SELLING.** The product and service exist, prospects know it, money is changing hands.

Everything in this roadmap backs up from that date.

---

## Three offers, all selling by Dec 11, 2027

| # | Offer | Price | Buyer | Sales cycle |
|---|---|---|---|---|
| 1 | **CMMC L2 Readiness Assessment** (services) | $15-25K per engagement | DIB SMB pursuing CMMC L2 cert | 30-60 days |
| 2 | **FIPS Compliance Scanner** (wedge product) | $500-1,000/mo SaaS | DIB SMB running AWS GovCloud workloads | 14-30 days |
| 3 | **CSRMFC AI Platform** (full compliance automation) | $2,000-5,000/mo SaaS | DIB SMB or small prime | 60-120 days |

All three sellable Dec 11, 2027. Platform may still be "design partner" tier at that date but packaged, priced, and under contract.

---

## PHASE 1 — SHIPPED ✅

- AWS GovCloud infrastructure (VPC, RDS, DynamoDB, KMS, API GW, WAF, Cognito, SES)
- 19 Lambdas on python3.12, FIPS 140-3 endpoints enforced (Stage 8.2)
- SRP + MFA login; passkey/WebAuthn end-to-end
- React 19 frontend with auth flows
- Shared + webauthn Lambda layers
- Crypto inventory workbook; eMASS POA&Ms open
- Documentation tree scaffolded in repo

## PHASE 2 — 24-DAY PTO SPRINT (Dec 12, 2026 – Jan 4, 2027)

Three ships, no slippage. See `02_SPRINT_PLAN_24_DAY.md` for day-by-day.

| Ship | What | Why it matters |
|---|---|---|
| **S1** | Harden Network Scanner module (Offer #2 demo-ready; Dec 12 pivot from standalone FIPS Scanner MVP) | Only way to have a paid product in Q1 2027 |
| **S2** | Sales motion live — BLUF brief, pitch deck, target list of 50, 20 outbound asks sent, 5 discovery calls booked | Only way to have contracts in Q1 2027 |
| **S3** | OSCAL SSP mapping doc complete + exporter scaffold (Offer #3 foundation) | Only way to have Platform demo in Q3 2027 |

Exit criteria Jan 4: all three ships closed. Pipeline seeded. Nothing else.

## PHASE 3 — Q1 2027 (Jan 5 – Mar 31) · 15-20 hrs/wk

**Offer #1 (Services):** First engagement signed, delivery underway
**Offer #2 (Scanner):** 2 paid pilots live @ $500/mo; Stripe billing integrated
**Offer #3 (Platform):** Stage 8.6 OSCAL SSP exporter working end-to-end

**Hard gate Mar 31, 2027:** ≥1 signed services contract OR ≥2 paying Scanner subs. If zero across both, something is wrong with the sales motion — pause build, fix sales.

## PHASE 4 — Q2 2027 (Apr 1 – Jun 30) · 15-20 hrs/wk

**Offer #1:** 2 engagements closed, 1 case study written
**Offer #2:** 5 paying subs, $2.5-5K MRR, first customer testimonial
**Offer #3:** Stage 8.7 OSCAL POA&M + Stage 8.8 framework catalog ingestion (NIST 800-53, 800-171, CMMC L2, CSF 2.0)

**Hard gate Jun 30, 2027:** Combined pipeline across all 3 offers = ≥15 qualified prospects. Multi-tenancy work begins for Platform.

## PHASE 5 — Q3 2027 (Jul 1 – Sep 30) · 15-20 hrs/wk

**Offer #1:** 3-4 engagements closed YTD; repeatable playbook; second-tier delivery (Sandra can run them with Fredrick technical backstop)
**Offer #2:** 10 subs, $5-10K MRR, Scanner v2 with multi-account support
**Offer #3:** Stage 8.9-8.10 framework mapping UI; Platform multi-tenancy complete; 1 design partner onboarded

**Hard gate Sep 30, 2027:** Platform demo-able to prospects. Services delivery doesn't require Fredrick for 100% of hours. Scanner has NPS/retention data.

## PHASE 6 — Q4 2027 (Oct 1 – Dec 11) · 15-20 hrs/wk

**Offer #1:** First renewal/expansion conversation; services carrying its weight
**Offer #2:** 15 subs, $7.5-15K MRR
**Offer #3:** 2 Platform design partners live and paying; third in negotiation

**DEADLINE Dec 11, 2027 — SHOPPING ACTIVE:**
- [ ] All 3 offers packaged with SOW, pricing, deck, demo
- [ ] Pipeline ≥25 qualified prospects
- [ ] ≥8 prospects in active negotiation
- [ ] ≥5 signed contracts across offers
- [ ] Combined contracted value ≥$150K ARR + ≥$75K services booked for 2028

---

## WHAT'S CUT (not in 12-month plan)

Explicitly deferred to post-Dec 2027, earned by hitting the deadline:

- Multi-agent SoD architecture (Stage 9)
- OSCAL Component Definitions (Stage 10)
- FIPS Scanner → continuous validation expansion
- AI-assisted mapping (Stage 11)
- Bidirectional OSCAL ingest (Stage 12)
- Supply chain compliance module
- Phishing-resistant auth attestation module
- Critical infrastructure (NERC CIP) profile
- Government sponsor pursuit (AF Platform One, DISA, DoD CIO)
- FedRAMP Moderate authorization pursuit
- CA→TX LLC conversion (admin — do when easy, not blocking)

These are the Year-2 roadmap. Not touched until Dec 11, 2027 gate hits.

---

## OPERATING CONSTRAINTS (non-negotiable)

- **Post-PTO bandwidth:** 15-20 hrs/wk on BIS3. Not negotiable unless something gets cut.
- **SANS LDR551 exam:** Feb/Mar 2027 — career capital, do not sacrifice for BIS3
- **FTN ATO overhaul:** day-job commitment, strictly separated from BIS3
- **Family evenings:** dinner is hard stop every day during PTO; weekends protected
- **Sandra:** part-time BIS3 helper (sales ops, admin, client comms), not engineer
- **Spend:** $200-400/mo infra baseline; keep burn below $1K/mo through Q3 2027

## KILL CRITERIA (what triggers a strategy rethink before Dec 11)

- **Jun 30, 2027:** Combined pipeline <15 prospects AND zero signed contracts → stop Platform build, double down on Services/Scanner
- **Sep 30, 2027:** Scanner MRR <$3K AND services cash <$25K YTD → platform strategy failed; pivot to pure services firm or shut it down
- **Any date:** 3 consecutive months of zero outbound activity → not a product/market problem, a founder-focus problem; address directly

## WHAT "SHOPPING ACTIVE" LOOKS LIKE ON DEC 11, 2027

- Fredrick has dedicated Tuesday/Thursday evening sales calls booked out 2 weeks
- Sandra sends Monday morning outbound batch (10 warm asks + 10 cold)
- Pipeline CRM (HubSpot free tier or similar) with 25+ named prospects, each with next action + date
- Three one-page product sheets live on website (service, scanner, platform)
- Three BLUF briefs sent to 50+ warm contacts over prior 90 days
- Demo environment ready, reproducible in 10 min
- Case studies published for first 2-3 customers
- Standard SOW + MSA templates reviewed by counsel, ready to send

If this exists Dec 11, 2027 — BIS3 is a real business, not a bet.
