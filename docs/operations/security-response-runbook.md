# Security Response Runbook

Owner: Fredrick Ballard (CTO) · Backup: Sandra Ballard (COO)
Last updated: 2026-12-14
Compliance: NIST SP 800-53 SI-2, SI-5, CP-9, IR-5

## Scope

This runbook governs how CSRMFC AI responds to:
- Published CVEs that affect our stack
- CISA KEV additions
- Dependabot/pip-audit/npm audit findings
- AWS Inspector findings
- Internal audit script RISK items (`09-security-audit.sh`, `10-backup-audit.sh`)

## Severity-to-SLA mapping

| Severity | CVSS | Also includes | Ack time | Fix target | Auto-merge after tests pass |
|---|---|---|---|---|---|
| Critical | ≥9.0 | Anything in CISA KEV; anything actively exploited in the wild | 1 hour | 24 hours | Yes |
| High | 7.0–8.9 | Auth, crypto, or data-exfil primitives | 24 hours | 7 days | Yes if minor version bump |
| Medium | 4.0–6.9 | Everything else with a CVE | 72 hours | 30 days | No — review PR |
| Low | <4.0 | Non-exploitable in context | 7 days | 90 days | No |

Deferrals beyond SLA require a written risk acceptance in
`docs/audits/risk-register.md` with:
- CVE / finding ID
- Compensating control (what blocks exploitation despite the gap)
- Review date (not >90 days)
- Owner signature

## Alert sources

| Source | Where it lands | Review cadence |
|---|---|---|
| Dependabot | GitHub Security tab + PRs | Monday weekly review |
| GitHub secret scanning | GitHub Security tab | Immediate (SMS if configured) |
| AWS Inspector | Security Hub console | Monday weekly review |
| AWS GuardDuty | Security Hub console | Monday weekly review + any SMS |
| CISA KEV feed | SNS topic `bis3-defense-alarms-dev` via `scripts/deploy/11-kev-watch.sh` | Weekly cron + Monday review |
| CloudWatch alarms | SNS `bis3-defense-alarms-dev` → email | Real-time (email already landing) |
| Weekly audit scripts | `docs/operations/weekly-security-log.md` | Monday weekly review |

## Monday weekly review (30 min)

1. Open the vuln dashboard (bookmark the CloudWatch dashboard once built).
2. Check Dependabot open PRs. Merge low-risk + passing tests. Label high-risk for manual review.
3. Run `./scripts/deploy/09-security-audit.sh | tee /tmp/sec-$(date +%Y%m%d).txt`
4. Run `./scripts/deploy/10-backup-audit.sh | tee /tmp/bak-$(date +%Y%m%d).txt`
5. Run `./scripts/deploy/11-kev-watch.sh` — tells you if anything new in KEV affects your stack
6. `diff` this week's audit output against last week's. New WARNs or RISKs → ticket as GitHub Issue, label with severity.
7. Append a summary entry to `docs/operations/weekly-security-log.md`:
   - Date
   - Dependabot PRs opened / merged / deferred
   - New KEV matches (if any)
   - Audit script diff summary
   - Open items at end of session

Commit the log file every week. **That IS the SI-2 audit trail for eMASS/3PAO.**

## Response playbook per severity

### Critical (CVSS ≥9 or KEV-listed)

1. **Ack within 1 hour.** Even if no immediate action, reply to the alert acknowledging you're aware.
2. **Assess exposure.** Is the vulnerable component actually reachable from untrusted networks? Dev-only components are lower priority than production-facing.
3. **If immediate patch available and tests pass:** merge within 24h. Full pytest + preflight + manual smoke test on `staging.csrmfc.com` before applying to prod.
4. **If no patch available:** implement compensating control (WAF rule, SG restriction, feature flag). Document in `docs/audits/risk-register.md` with expected patch ETA.
5. **If prod exploited:** declare incident. Run IR playbook (separate doc, build next).
6. Add entry to `weekly-security-log.md` with CVE, severity, exposure, action taken.

### High (CVSS 7.0–8.9)

1. Ack within 24h.
2. Patch within 7 days.
3. Standard preflight + smoke test.
4. Document in weekly log.

### Medium & Low

1. Added to monthly patch cycle (last Friday).
2. Dependabot auto-PR aging past 90d → manual review and either merge or document deferral.

## Monthly patch cycle (last Friday)

1. `npm outdated` + `pip list --outdated` — surface everything behind
2. Bump to current minor versions (not major — those need a full validation sprint)
3. Full regression: `./scripts/deploy/00-preflight.sh` + manual auth flow test
4. Tag release `v2.X.Y-monthly-patch-YYYYMM`
5. Push → both GH Actions workflows re-run and redeploy clean versions
6. Entry in `weekly-security-log.md` noting the monthly cycle ran

## Quarterly review (first Monday of Jan/Apr/Jul/Oct)

1. Review `docs/audits/risk-register.md` — anything past review date?
2. Review 90-day Dependabot deferrals — bump or justify
3. Review this runbook — does the SLA still match reality? Update version at top.
4. Rotate access keys per 90-day policy
5. Verify break-glass admin procedure still works (test login with YubiKey #2)

## Escalation and dark-day fallback

If no weekly log entry for 14 days:
- Sandra (COO) pings Fredrick by text + call.
- No response within 48h: Sandra contacts his SANS cohort contacts and primary care.
- No response within 72h: Sandra powers down staging environment (reduces blast radius while ownership is resolved).

This is intentionally documented so compliance frameworks (CMMC, FedRAMP) have the fallback recorded, and so the ops burden isn't invisible.

## Tool inventory (what's currently wired)

| Tool | Status | Source |
|---|---|---|
| GuardDuty | Enabled | Audit script section 9 |
| Security Hub | Enabled | Audit script section 9 |
| IAM Access Analyzer | Enabled (`bis3-defense-external`) | Manual CLI 2026-12-13 |
| AWS Inspector (Lambda) | **Not yet enabled** | Backlog |
| Dependabot | **Not yet enabled** | Backlog — this week |
| GitHub push protection | **Not yet enabled** | Backlog — this week |
| `.github/workflows/security.yml` | **Not yet created** | Backlog — this week |
| CISA KEV watcher | **Not yet created** (`scripts/deploy/11-kev-watch.sh` drafted) | Backlog — this week |
| Risk register | **Not yet created** (`docs/audits/risk-register.md`) | Backlog |

## Change log

- 2026-12-14 Initial draft (Fredrick Ballard)
