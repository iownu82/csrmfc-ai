# 24-Day PTO Sprint Plan
**Window:** Dec 12, 2026 (Sat) – Jan 4, 2027 (Mon)
**Owner:** Fredrick Ballard
**Daily shape:** Gym 5-7a · SANS LDR551 late morning · BIS3 afternoon (5-6 hrs) · Family evening hard stop

## THREE SHIPS, NO SLIPPAGE

| Ship | Deliverable | Days budgeted |
|---|---|---|
| **S1** | Harden Network Scanner module (existing in-app module, `src/components/NetworkScanner.jsx`) — demo-ready, screencast recorded | 10 days |
| **S2** | Sales motion live — BLUF + deck + 50 targets + 20 outbound sent + 5 calls booked | 6 days |
| **S3** | OSCAL SSP mapping doc + exporter scaffold | 8 days |

Total 24 days. Zero buffer. Scope cut, not date slipped.

> **Dec 12 pivot:** S1 changed from "build standalone FIPS Compliance Scanner MVP" to "harden + ship the Network Scanner module already in the app." The standalone `backend-lambdas/fips-scanner/` was deleted as dead code (`356af9e`) and the `feat/fips-scanner-mvp` branch was removed on Dec 17. **Do not restore either one.** The day-by-day scanner tasks in Weeks 1–2 below describe the old plan and are superseded. Do all S1 work inside the Network Scanner module.

---

## WEEK 1 (Dec 12 – Dec 18) — Pre-flight + Scanner foundation

> ⚠️ The scanner tasks in Weeks 1–2 are superseded by the Dec 12 pivot (see note above). They are kept for history only.

### Sat Dec 12 — Day 1 (Pre-flight + branch)
- [ ] Commit Terraform lock bump: `git add infra/backend/.terraform.lock.hcl && git commit -m "chore(terraform): bump hashicorp/archive to 2.8.1" && git push`
- [ ] Create feature branches: `feat/fips-scanner-mvp`, `feat/stage-8-6-oscal-ssp-export`
- [ ] Spin up Python venvs for both
- [ ] Install for Scanner: `boto3`, `pydantic`, `jinja2` (report rendering), `pytest`
- [ ] Install for OSCAL: `oscal-pydantic`, `compliance-trestle`
- [ ] Clone NIST OSCAL content repos to `~/oscal-research/`
- [ ] Create `docs/strategy/master-roadmap.md` (copy from the roadmap doc)
- [ ] **Evening 1 hr:** sketch Scanner architecture on paper — what gets scanned, what the report contains, how customer runs it

### Sun Dec 13 — Day 2 (Scanner architecture)
- [ ] Write `backend-lambdas/fips-scanner/README.md` — what it scans, what it outputs
- [ ] Define JSON output schema for scanner results
- [ ] Define scan targets v1:
  - Lambda env vars: `AWS_USE_FIPS_ENDPOINT=true` check across all customer Lambdas
  - KMS key policies: customer-managed vs AWS-managed, rotation enabled
  - RDS encryption at rest + in transit (SSL enforcement)
  - S3 bucket encryption + bucket policy TLS enforcement
  - API Gateway TLS policy (TLS 1.2+ minimum)
- [ ] IAM policy document for read-only customer role (`FIPSScannerReadOnly`)
- [ ] Decision: standalone CLI vs Lambda-hosted vs React UI? **Decide: start CLI/Lambda hybrid, add UI by Day 8**

### Mon Dec 15 — Day 3 (Scanner: Lambda scanner v1)
- [ ] Write scanner handler: iterate Lambda functions, check env vars
- [ ] Write KMS scanner module
- [ ] Unit tests for both
- [ ] Mock AWS responses for local dev

### Tue Dec 16 — Day 4 (Scanner: RDS + S3 modules)
- [ ] RDS scanner module (encryption, SSL)
- [ ] S3 scanner module (bucket-level encryption, bucket policy TLS)
- [ ] Unit tests
- [ ] Integration test against your own GovCloud account

### Wed Dec 17 — Day 5 (Scanner: API GW + report)
- [ ] API Gateway scanner module (TLS policy, custom domain certs)
- [ ] Jinja2 report template: HTML + Markdown + JSON outputs
- [ ] POA&M-ready format: each failed check becomes a draft POA&M entry with SC-13 / SC-8 / SC-28 mapping

### Thu Dec 18 — Day 6 (Scanner: hosting + cross-account)
- [ ] Decide hosting model: single-tenant customer-deployed vs multi-tenant BIS3-hosted
- [ ] **Decide: BIS3-hosted, cross-account IAM role assumption** — faster for pilot, no customer install
- [ ] Terraform for scanner Lambda + IAM trust policy template
- [ ] Customer onboarding doc (how they grant trust + name their role)

---

## WEEK 2 (Dec 19 – Dec 25) — Scanner polish + Sales kickoff

### Fri Dec 19 — Day 7 (Scanner: web UI)
- [ ] Add React page at `/scanner` — enter AWS account ID + role ARN → trigger scan → poll for results → render report
- [ ] API endpoints: `POST /api/v1/scanner/scan` + `GET /api/v1/scanner/results/{scan_id}`
- [ ] Store scan history in RDS

### Sat Dec 20 — Day 8 (Scanner: end-to-end test + screencast)
- [ ] Full E2E test: create a 2nd GovCloud sub-account, run scanner against it, verify report
- [ ] Fix bugs that surface
- [ ] Record 5-minute Loom screencast: customer onboarding → scan → report walkthrough
- [ ] **S1 SHIPPED** — Scanner MVP demo-ready

### Sun Dec 21 — Day 9 (Sales: BLUF + deck)
- [ ] Review `03_BLUF_SALES_BRIEF.md` (Claude's draft), personalize to voice
- [ ] Build 10-slide capabilities deck (title + problem + solution + 3 offers + proof + team + ask + contact + next step)
- [ ] Set up free HubSpot CRM
- [ ] Draft 3 email templates: warm intro ask, cold DIB outbound, prime SBLO intro

### Mon Dec 22 — Day 10 (Sales: target list)
- [ ] Build target list of 50 DIB SMBs pursuing CMMC L2:
  - Pull from SAM.gov Contract Awards CSV filtered by NAICS 336413/336412/334511/332710/336414/541712/541330/541715 + set-aside flags
  - Pull from Cyber AB Marketplace (registered CMMC organizations)
  - Pull 10 warm connections from LinkedIn (prior DoD program, AOC and Army DCO colleagues)
- [ ] Enrich with company size, website, CEO/CISO name, warm connection path if any

### Tue Dec 23 — Day 11 (Sales: outbound)
- [ ] Send 20 outbound: 10 warm LinkedIn asks + 10 cold emails
- [ ] Book Calendly with 30-min discovery slots Jan 8-15
- [ ] Set up sales inbox + auto-signature with BLUF PDF link

### Wed Dec 24 — Day 12 (SCALE BACK — 2-3 hrs SANS only)
- SANS block only; family focus
- Optional 1 hr: triage inbound replies if any landed

### Thu Dec 25 — Day 13 (HOLIDAY)
- Fully off BIS3. Family only.

---

## WEEK 3 (Dec 26 – Jan 1) — OSCAL foundation + Sales iteration

### Fri Dec 26 — Day 14 (OSCAL: mapping doc + schema study)
- [ ] Open `docs/architecture/oscal-ssp-mapping.md`
- [ ] Study NIST OSCAL v1.1.3 SSP schema against FedRAMP sample SSPs
- [ ] Draft Metadata section mapping
- [ ] Draft System Characteristics section mapping

### Sat Dec 27 — Day 15 (OSCAL: System Implementation + Control Implementation sections)
- [ ] Draft System Implementation section mapping (users, components, inventory)
- [ ] Draft Control Implementation section mapping (implemented-requirements, by-components)
- [ ] Draft Back Matter section mapping

### Sun Dec 28 — Day 16 (OSCAL: gold reference SSP)
- [ ] Hand-craft gold-reference OSCAL SSP for BIS3 Defense itself
- [ ] Validate against NIST OSCAL CLI
- [ ] Iterate until clean pass

### Mon Dec 29 — Day 17 (OSCAL: exporter scaffold)
- [ ] Scaffold `backend-lambdas/oscal-ssp-export/`
- [ ] `metadata.py` serializer + unit tests
- [ ] `system_characteristics.py` serializer + unit tests

### Tue Dec 30 — Day 18 (OSCAL: core serializers)
- [ ] `system_implementation.py` serializer + unit tests
- [ ] `control_implementation.py` serializer + unit tests (basic — no edge cases yet)

### Wed Dec 31 — Day 19 (OSCAL: validation + push)
- [ ] `validation.py` wrapping NIST OSCAL CLI
- [ ] Integration test: BIS3 SSP → OSCAL JSON → NIST validator → PASS
- [ ] Commit + push
- [ ] **S3 SHIPPED** — Mapping doc done + exporter scaffold validates

### Thu Jan 1 — Day 20 (HOLIDAY — half day BIS3)
- Morning: sales follow-up on any discovery call replies
- Afternoon: family focus

---

## WEEK 4 (Jan 2 – Jan 4) — Sales closeout + sprint wrap

### Fri Jan 2 — Day 21 (Sales: second wave)
- [ ] Send second outbound wave: 20 more (targets from list, prospects who didn't reply round 1)
- [ ] Follow-up emails to round-1 non-responders
- [ ] Book any additional discovery calls

### Sat Jan 3 — Day 22 (Sales: discovery call prep)
- [ ] Pre-call research on booked prospects
- [ ] Customize deck per prospect
- [ ] Discovery call script refinement

### Sun Jan 4 — Day 23 (Sprint wrap)
- [ ] Final commit + push of everything
- [ ] Update `docs/strategy/master-roadmap.md` with actual sprint results
- [ ] Write sprint retro: what shipped, what cut, what learned
- [ ] Confirm all 5+ discovery calls on calendar for week of Jan 5-12
- [ ] **S2 SHIPPED** — Sales motion live

### Mon Jan 5 — Day 24 (PTO day 0 → return to work)
- Light day — no BIS3 code
- Review calendar for the week ahead (day job resumes + first BIS3 discovery calls)
- Transition to 15-20 hrs/wk sustainable pace

---

## SPRINT EXIT CRITERIA (must all be true Jan 4 EOD)

- [ ] Network Scanner module hardened and demo-able end-to-end
- [ ] 5-minute screencast of Network Scanner recorded and hosted
- [ ] BLUF brief + 10-slide deck + 3 email templates published to `docs/sales/`
- [ ] 50 named prospects in HubSpot CRM
- [ ] 20+ outbound touches sent
- [ ] 5+ discovery calls booked for week of Jan 5-12
- [ ] OSCAL SSP mapping doc complete (all sections)
- [ ] OSCAL exporter scaffold validates gold-reference SSP against NIST CLI
- [ ] Git tag `v1.11-sprint-close-jan-04` pushed

---

## IF SOMETHING MUST BE CUT

Priority order (top = cut last):
1. **Network Scanner module hardening** — only sellable product by Mar 31. Cannot cut.
2. **Sales motion live** — without this, nothing to sell. Cannot cut.
3. **OSCAL mapping doc** — foundation for Q1-Q2. Can trim to Metadata + System Characteristics only.
4. **OSCAL exporter scaffold** — nice-to-have for sprint; can push to Jan 5-15.

**If Network Scanner hardening takes 14 days instead of 10:** cut OSCAL exporter scaffold entirely, finish only mapping doc.
**If sales motion lands 3 discovery calls instead of 5:** proceed, that's still enough to pressure-test the pitch.
**If OSCAL mapping doc isn't done:** finish it the first weekend post-PTO.
