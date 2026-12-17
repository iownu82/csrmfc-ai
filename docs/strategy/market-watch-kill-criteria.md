# Market Watch + Kill Criteria + Positioning Triggers
**Owner:** Fredrick Ballard · BIS3 Defense
**Updated:** 2026-12-11
**Review cadence:** Monthly checkpoint (last Friday of each month), plus any time a Watch Item fires

---

## STANDING DIRECTIVES (how we operate)

1. **Straight answers.** When assessing BIS3 progress, market fit, or external changes, Claude gives the honest read — including "this isn't working, kill it" if that's the evidence. No encouragement-coded softening.
2. **Kill criteria are real.** Fredrick has stated he will shut down CSRMFC AI if the evidence says to. The question "should we still be doing this?" is on the table at every gate.
3. **Day-job W2 income is not a safety net** for the BIS3 pace. CSRMFC AI must stand on its own commercial viability by Dec 11, 2027.
4. **Positioning must track the cyber + AI threat landscape.** When something big happens (major breach, new CMMC rule, DoD AI directive), it's assessed against what BIS3 can credibly say and sell.

---

## MARKET WATCH LIST (monitor + flag changes)

### CMMC 2.0 Rule Movement
- **CFR 32 Final Rule** (2024) — effective; stable but amendments possible
- **CFR 48 Final Rule (DFARS 252.204-7021)** — expected 2026-2027; will fully activate CMMC assessment requirements in DoD contracts
- **C3PAO ecosystem growth** — more assessors = more demand pressure on DIB SMBs
- **CMMC Level 1 → Level 2 transitions** — every DIB SMB graduating from L1 self-assessment to L2 third-party = buying window
- **Why it matters:** Our pricing model + buyer persona both assume DFARS 7021 contract pressure. If 7021 slips past 2027, services pipeline softens.

### NIST Framework Updates
- **NIST SP 800-171 Rev 3** — published 2024, DoD adoption timeline still clarifying
- **NIST SP 800-53 Rev 6** — no public date; Rev 5 stable
- **CSF 2.0** — published 2024, stable
- **OSCAL** — currently v1.1.3; v1.2 rumored but no firm date
- **Why it matters:** When any of these update, our framework catalogs need refresh; could accelerate or delay our mapping Stage (8.8-8.10).

### DoD AI Procurement Direction
- **CDAO (Chief Digital & AI Officer)** — buying through Tradewinds / Task Order model
- **AF Platform One** — building AI/ML workloads; ATO sponsor target for future
- **CJADC2** — joint all-domain command/control; AI heavy
- **Replicator Initiative** — autonomous systems, 2026-2027 build-out
- **Executive Orders on AI + national security** — watch for any that mandate compliance automation
- **Why it matters:** DoD is buying AI-adjacent compliance tooling. If a specific initiative (e.g. "AI SSP generation") gets funded, we want to be ready to pitch.

### Major Cyber Attack Events (positioning triggers)
Already inventoried 2026-12-11:
- Credential-based breaches (Snowflake, Aflac, PennKey) → **our passkey story responds**
- Supply chain (NPM Shai-Hulud, XZ Utils, Trivy) → **our story DOESN'T respond — gap**
- Ransomware on critical infra (CE Oltenia, Danish water, LG Energy) → **gap**
- Chinese APT (Volt/Salt Typhoon) → **partial — our compliance story accelerates response but not detection**
- Mass data breaches (NPD 2.9B records) → **tangential — compliance helps post-breach notification**

**When a new major event happens:** 48-hour decision on whether we have a credible response. If yes, lead outbound with it that week. If no, note the gap in backlog and don't pretend otherwise.

### Competitive Movement
- **Vanta** — ~$350M raised, pursuing FedRAMP; any announcement of CMMC L2 product = direct threat
- **Drata** — ~$328M raised; similar trajectory
- **Secureframe** — slower but same direction
- **Hyperproof** — adjacent; watch for DoD positioning
- **Big 4 (Deloitte, PwC, EY, KPMG)** — won't ship product but could underprice services
- **Defense primes (Booz Allen, SAIC, Leidos, GDIT)** — have internal GRC tooling; could spin out
- **Why it matters:** Our 12-24 month first-mover window closes if Vanta/Drata ships a credible CMMC L2 product. We need to lock in design partners before that.

### AI Threat Landscape
- **Prompt injection attacks** — LLM-assisted phishing, data exfil
- **Model poisoning** — training data compromise
- **AI-generated malware** — polymorphic, hard to signature
- **Autonomous agent misuse** — AI agents with tool access doing damage
- **Deepfake-enabled social engineering** — exec impersonation for wire fraud
- **Why it matters:** The CSRMFC AI positioning should include "we help you certify AI workloads" as a future differentiator (NIST AI RMF, DoD responsible AI principles). Stage 9 multi-agent SoD architecture is our native answer to "how do you keep AI agents in bounds."

---

## KILL CRITERIA (when to shut it down, not pivot)

Explicit, dated triggers for a hard kill decision:

### Market-level kill triggers
- **CMMC 2.0 rescinded or indefinitely paused** → core buying trigger gone; pivot or shut down
- **DoD mandates a single-vendor OSCAL compliance platform contract** (e.g. Palantir / Booz Allen wins exclusive) → buying window closes
- **Vanta/Drata launches credible CMMC L2 product with ≥$10M marketing budget** before we have ≥10 paying customers → first-mover window closed, we lose

### Business-level kill triggers (from Master Roadmap)
- **Mar 31, 2027:** Zero signed services contracts AND zero paying Scanner subs → sales motion broken, not a scope issue
- **Jun 30, 2027:** Combined pipeline <15 prospects → demand hypothesis wrong
- **Sep 30, 2027:** Scanner MRR <$3K AND services cash <$25K YTD → platform story unbuyable; pivot to pure services firm OR shut down
- **Dec 11, 2027:** Fewer than 3 signed contracts across all offers → "shopping active" deadline missed; evaluate Q1 2028 for wind-down vs pivot

### Founder-level kill triggers
- **3 consecutive months of <15 hrs/wk BIS3 time** → honest signal that priorities shifted
- **SANS GSLC/GSOM failure requiring multiple retakes** → bandwidth collapse; cut BIS3 scope dramatically or pause
- **Family health or financial event** → non-negotiable, pause and reassess
- **Fredrick decides he doesn't want to do this anymore** → not failure, legitimate ending; close with dignity

### What is NOT a kill trigger
- Slow months (expected with 15-20 hrs/wk pace)
- Rejection from 10-20 prospects (normal sales rate)
- Competitor announcements that aren't DoD-focused
- Vanta/Drata raising more money (they already have plenty)
- One big missed feature (we can ship it next quarter)

---

## POSITIONING TRIGGERS (when to update the pitch)

Fire if any of these happen — update BLUF brief + outbound within 1 week:

| Event | Positioning move |
|---|---|
| New major DIB breach (credential-based) | Lead with passkey story |
| CMMC 2.0 CFR 48 published final | Lead with "the deadline just got real" angle |
| DoD AI governance directive | Lead with multi-agent SoD story + Crypto Agent as validated boundary |
| OSCAL v1.2 released | Announce support in 30 days; demonstrates platform agility |
| Volt/Salt Typhoon escalation | Accelerate Critical Infrastructure Profile (post-MVP backlog) |
| A prime contractor announces CMMC subcontract requirement | Direct outbound to that prime's SBLO |
| Government shutdown / budget crisis | Pause gov outreach, double down on DIB SMB |

---

## MONTHLY CHECKPOINT (last Friday each month, 30 min)

Review:
1. Where are we vs. Master Roadmap this month?
2. Any Market Watch items fire this month?
3. Any Kill Criteria flirted with?
4. Pipeline health: new prospects, moved prospects, lost prospects
5. Decision point: continue, adjust, or escalate?

Checkpoint output: 1-paragraph update appended to `docs/strategy/checkpoints.md` with date and decision.

---

## AI + CYBER ATTACK POSITIONING NARRATIVE (how to talk about it)

The pitch arc Fredrick runs on calls:

> "The cyber attack landscape in 2026 is dominated by three trends: stolen credentials (Snowflake, Aflac, PennKey — passwords stolen, MFA bypassed, dwell time measured in months), supply chain compromise (NPM Shai-Hulud, XZ Utils — trust in build pipelines broken), and AI-enabled threats (prompt injection, deepfake social engineering, autonomous agent misuse).

> Meanwhile, the DoD compliance regime is tightening fast: CMMC 2.0 CFR 32 is final, CFR 48 is coming, and DFARS 252.204-7021 will make non-compliance a contract-loss event for ~220,000 DIB companies.

> CSRMFC AI is built where those two realities meet. We ship the controls — passkey-based phishing-resistant authentication, FIPS 140-3 endpoint enforcement, OSCAL-native evidence output, multi-agent separation-of-duties for AI workloads — that both reduce attack surface and generate the compliance artifacts auditors require.

> We're not a GRC checkbox tool. We're a DoD-native compliance platform that answers both 'are we defensible?' and 'can we prove it?' at once."

---

## STRAIGHT-TALK PROMISES FROM CLAUDE (meta-rules I follow)

- When a plan slips, I say by how much and what we cut.
- When a feature isn't valuable to a buyer, I say so even if we spent weeks on it.
- When the competitive landscape changes, I flag it within the next session.
- When Fredrick's bandwidth evidence (commits, outbound counts, calls booked) shows the plan is unrealistic, I say so.
- When Fredrick asks "should I keep doing this?" I answer from the data, not from loyalty to prior sunk cost.
- When sales conversations happen, I help prep them — but I won't pretend bad fits are good fits.
