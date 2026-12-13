# CSRMFC AI — Zero Trust & Encryption Architecture (v2)

**Status:** Design, governing document for all security-architecture decisions
**Author:** Fredrick Ballard (CTO, BIS3 LLC) + architectural review
**Date:** 2026-12-12
**Scope:** All CSRMFC AI backend, frontend, and data surfaces
**Target compliance:** FedRAMP High, CMMC L3, DoD CC SRG IL4–IL5, NIST SP 800-207 (Zero Trust Architecture)

---

## Why this document exists

CSRMFC AI's security posture must stand up to a federal 3PAO assessment,
a customer architect's design review, and an active-threat scenario where
one or more components are assumed compromised. This document is the
governing architecture that every other security-relevant decision chains
back to.

Related chapters:
- `auth-v2-access-id.md` — authentication surface (Access ID + CAC/YubiKey)
- `../hosting-policy.md` — infrastructure boundary (GovCloud / FedRAMP-only)
- `../audits/SECURITY-AUDIT-20261212.md` — baseline findings
- `../demo-mode.md` — segregated non-prod builds
- `../../backend-lambdas/_shared/secrets-setup.md` — AU-9 role allowlist

## The governing principle

**Zero Trust (NIST SP 800-207):** never trust, always verify. Every
request authenticated and authorized explicitly. No implicit trust based on
network location. Assume breach.

Five pillars adapted to CSRMFC AI's surfaces:

| Pillar | Translation to CSRMFC AI |
|---|---|
| **Verify explicitly** | Every API request carries a Cognito JWT verified on every Lambda invocation. Session is proven at every hop, not just at login. |
| **Least privilege access** | Per-role DB credentials (AU-9), per-tenant KMS keys, IAM resource-scoped (no `*`), per-Lambda security groups. |
| **Assume breach** | Every component designed as if its neighbor is compromised. No raw key material at rest. Session-scoped KMS grants. Mass-decrypt alerting. |
| **Encrypt in transit + at rest** | TLS 1.2+ with FIPS endpoints. RDS + S3 encrypted with customer-managed KMS CMKs. Column-level envelope encryption for sensitive fields. |
| **Continuous verification** | Mid-session re-prompt for admin ops. JWT short TTL (15 min). CloudTrail + GuardDuty + Security Hub for continuous monitoring. |

---

## Current state vs target state

| Layer | Current | Target (v2) | Gap effort |
|---|---|---|---|
| Identity | Email + password + TOTP (AAL2) | Access ID + CAC/YubiKey (AAL3) | See auth-v2 doc |
| Session | 15-min idle timeout | 15-min idle, 8-hr absolute, re-prompt for admin ops | ~8 hours |
| JWT verification | Every Lambda, via `_shared/jwt_verifier.py` ✅ | Keep | Done |
| DB credentials | Per-role allowlist enforced at cold-start (C-3 fix) ✅ | Keep + add per-tenant KMS | Done + 4 hours |
| Data at rest | RDS AWS-managed KMS | Per-tenant customer-managed CMK | ~2 weeks |
| Column-level encryption | None | Envelope encryption for sensitive fields | ~1 week |
| Session attestation on KMS | None | Encryption context bound to Access ID | ~3 days |
| Network segmentation | One VPC + one SG per environment | Per-Lambda SGs with egress allowlists | ~2 days |
| Visibility | CloudWatch Logs | + CloudTrail analytics, GuardDuty, Security Hub, Athena on logs | ~3 days |
| Device attestation | None | FIDO2 attestation on YubiKey enrollment | ~1 day |

---

## Encryption model — three-tier envelope

Zero Trust means an attacker who gets one layer still faces the next.

### Tier 1 — Baseline at-rest (FedRAMP High floor)

- **RDS Postgres**: storage encrypted with customer-managed KMS CMK (NOT the default AWS-managed `aws/rds` key). Automated backups and snapshots inherit the CMK.
- **Secrets Manager**: all credentials encrypted with a dedicated CMK; FIPS endpoint (`secretsmanager-fips.us-gov-west-1.amazonaws.com`) enforced in `_shared/db.py`.
- **S3 buckets** (CFN backups, future artifact storage): SSE-KMS with customer-managed CMK, bucket policy denies unencrypted PUTs.
- **CloudWatch Logs**: encrypted with CMK.
- **EBS** (Lambda local storage, ephemeral): encrypted by default.
- **In transit**: TLS 1.2+ with FIPS cipher suites only. AWS-LC cert #4631. Cognito at the FIPS endpoint (`cognito-idp-fips.us-gov-west-1.amazonaws.com`). All configured.

### Tier 2 — Per-tenant key isolation

Each tenant gets their own KMS CMK. Blast radius of one tenant's key compromise is one tenant.

```
Tenant "ballard-is3"  →  CMK  alias/csrmfc/tenant/ballard-is3
Tenant "customer-X"   →  CMK  alias/csrmfc/tenant/customer-X
Tenant "customer-Y"   →  CMK  alias/csrmfc/tenant/customer-Y
```

**Key policy on each tenant CMK:**
- `kms:Decrypt` allowed only when `ViaService` is `rds.us-gov-west-1.amazonaws.com` for the DB-layer calls, OR when the caller is the specific Lambda execution role AND the request includes a matching `EncryptionContext`.
- `kms:Encrypt` scoped the same way.
- `kms:ScheduleKeyDeletion` requires multi-party approval (Admin role AND Security role AND 30-day cooldown). Dead man's switch for ransomware scenarios.

**Customer-controlled option (XKS):** for customers who require hold-your-own-key, configure KMS External Key Store pointing at a customer-operated HSM. If the customer disables their HSM, their data is unreadable immediately. This is a premium tier capability — most customers won't use it; some will insist.

### Tier 3 — Field-level encryption with session attestation

The magic layer that makes compromise expensive.

**Sensitive fields** (in order of priority):
1. `audit_log.details` (POAM descriptions, actor PII)
2. `poam.description`, `poam.comments`, `poam.milestones`
3. `sprs_assessment.statuses`, `sprs_assessment.metadata`

**Envelope encryption pattern:**

```
          Plaintext field
              │
              ▼
        ┌─────────────┐
        │ Generate DEK│ ← 256-bit random, per-write
        └─────────────┘
              │
              ▼
   ┌─────────────────────────┐
   │ Encrypt plaintext w/ DEK│   AES-256-GCM
   └─────────────────────────┘   + 96-bit IV (counter + random)
              │                  + 128-bit auth tag
              ▼
       Ciphertext stored in column
              +
   ┌─────────────────────────┐
   │ Encrypt DEK w/ tenant   │   KMS Encrypt call
   │ CMK + EncryptionContext │   context includes:
   └─────────────────────────┘     - tenant_id
              │                    - access_id (from session JWT)
              ▼                    - row_id (post-INSERT)
       Encrypted DEK stored
       in sibling column
```

**To decrypt:** Lambda calls KMS `Decrypt` with the stored encrypted DEK AND the exact same encryption context. KMS enforces the context. If a compromised Lambda tries to decrypt without a valid session JWT (and therefore without a valid Access ID claim), the KMS call fails. Every `Decrypt` call logs to CloudTrail with the context — mass-decrypt by one principal in a short window = GuardDuty alert.

**Why not just use the tenant CMK directly?** You could, but DEK-per-write gives:
- **Rotation without re-encrypting**: rotate tenant CMK, DEKs stay valid (they're in old-key-encrypted form until rewritten)
- **Partial compromise containment**: one leaked DEK exposes one field, not everything
- **Bulk decrypt detection**: one `Decrypt` per field means a scraper makes N calls = noisy in CloudTrail

### Tier 4 — Client-side encryption (future, for compartmented data)

**Not for v2.** Reserved for a hypothetical TS/SCI compartmented-data capability. Browser encrypts with a key derived from YubiKey PRF extension (FIDO2 extension spec), server never sees plaintext. Loses tenant-wide features for marked fields; separate opt-in UI. Document only, don't build until a customer demands it.

---

## Fail-closed guarantees

**By default, nothing decrypts:**

| Attacker capability | What they get | Why they can't do more |
|---|---|---|
| DB backup stolen | Ciphertext only | No KMS access from a stolen DB |
| Lambda code stolen | Can call API path | Needs valid Cognito session |
| Session cookie stolen | Decrypt for that user | 15-min expiry; re-auth required |
| IAM role compromised | Can call KMS `Decrypt` | Requires valid encryption context (incl. Access ID from a real JWT) — fails without a session |
| KMS key accidentally deleted | Permanent data loss | Dead man's switch is intentional; 30-day scheduled deletion with alarms |
| Lambda env var leaked | Secret ARNs, config | Still needs Cognito + KMS access paths |
| Supply chain compromise (dep) | Code execution in Lambda | Egress allowlist blocks data exfil to attacker C2 |

**Explicit deny mechanisms:**

- Lambda IAM policy: `kms:Decrypt` only allowed when `kms:EncryptionContext:access_id` matches `${aws:userid}` suffix derived from JWT. No session = no decrypt.
- Lambda VPC egress: allowlist only `*.us-gov-west-1.amazonaws.com`, your RDS endpoint, your Cognito endpoint. No direct internet.
- KMS Key Policy: deny all unless `ViaService = rds.us-gov-west-1.amazonaws.com` OR `PrincipalArn` is the specific Lambda execution role.
- CloudTrail: all KMS operations logged, GuardDuty rule on mass-decrypt.
- DB level: C-3 role allowlist refuses connections as master (defense in depth for compromised Secrets Manager).

---

## Micro-segmentation

Current: one VPC with three private subnets, one security group shared across all Lambdas.

Target: one SG per service, minimal mesh.

```
┌─────────────────────────────────────────────────────┐
│ VPC 10.0.0.0/16                                     │
│                                                     │
│  ┌───────────────────────┐                          │
│  │ Lambda SG: audit-logs │ ── egress ──> RDS SG     │
│  │                       │               (5432 only)│
│  │                       │ ── egress ──> SM SG      │
│  │                       │               (443 only) │
│  └───────────────────────┘                          │
│                                                     │
│  ┌───────────────────────┐                          │
│  │ Lambda SG: poam       │ ── egress ──> RDS SG     │
│  │                       │               (5432 only)│
│  └───────────────────────┘                          │
│                                                     │
│  ┌───────────────────────┐                          │
│  │ Lambda SG: sprs       │ ── egress ──> RDS SG     │
│  │                       │               (5432 only)│
│  └───────────────────────┘                          │
│                                                     │
│  (Lambdas CANNOT talk to each other — no cross-     │
│   service SG rules. Communication is only via the   │
│   API Gateway + Cognito-verified requests.)         │
└─────────────────────────────────────────────────────┘
```

**VPC endpoints** (interface, not gateway):
- Secrets Manager
- KMS
- CloudWatch Logs
- STS (for KMS grants)

Egress to `0.0.0.0/0` blocked at the subnet route table. All AWS service calls stay inside the VPC network.

---

## Continuous verification

Short-term session validity is just the start. Add mid-session re-prompts for high-risk actions.

**Risk-based re-authentication:**

| Action | Requires |
|---|---|
| View own data | Standard session (15-min JWT) |
| View another user's data in same tenant | Standard session |
| Edit a POAM | Standard session |
| Approve an ISSM-level unlock | WebAuthn re-tap (last tap < 2 min) |
| Delete (soft-delete) a POAM | WebAuthn re-tap |
| Generate an admin export | WebAuthn re-tap |
| Create a user | WebAuthn re-tap + justification text (AU-10) |
| Rotate a KMS key | WebAuthn re-tap + Security role approval (second person) |
| Decrypt bulk audit log | WebAuthn re-tap + justification + fire-off alert to all tenant admins |

Mechanism: Cognito supports WebAuthn step-up via an extra `auth_time` claim. Frontend checks claim age before posting high-risk actions; if stale, prompts for a re-tap. Lambda enforces the age check server-side too.

---

## Observability

**CloudTrail → Athena → dashboards:**

- All KMS operations logged, partitioned by date + source principal
- All Cognito events (login success, MFA fail, admin create, admin disable)
- All API Gateway requests (method, path, response status, auth outcome)
- All Lambda invocations (duration, memory, cold start)

**GuardDuty:**
- Threat Intel + VPC Flow Logs analysis
- Alert on: unusual KMS decrypt pattern, Cognito brute-force, exfiltration attempt to unknown IP

**Security Hub:**
- CIS GovCloud Benchmark
- FedRAMP controls auto-mapped from above
- Findings aggregated across accounts if you ever go multi-account

**Audit log self-verification:**
- Hash chain (C-4 shipped tonight) — tamper detection
- Scheduled Lambda walks `audit_log_verify_chain_structure` for each tenant nightly; emails on break
- 3PAO can invoke the verifier themselves via admin console button

---

## Dead man's switch

If CSRMFC AI's ops team is incapacitated (compromise, legal hold, or Fred falls off a cliff), what happens?

**Automatic shutdown triggers:**
- No successful admin login in 30 days → alert to designated backup contact (Sandra Ballard, per Trust papers)
- No successful JWT verification in 7 days → system assumed abandoned; freeze state
- KMS CMK scheduled for deletion → 30-day countdown; any revoked signature requires all three: Fred's YubiKey + Sandra's YubiKey + a notarized legal document

**Data recovery assurances:**
- RDS automated backups encrypted with tenant CMK, retained 35 days
- RDS snapshots (manual, pre-migration) encrypted, indefinite retention
- Dead man's switch for CMK deletion means a ransomware attacker can't instantly destroy evidence

---

## Attack scenarios + mitigations

### Scenario 1: SQL injection in a Lambda

**Attacker:** can run arbitrary SQL as the Lambda's DB role (`audit_app` etc).

**Mitigations working:**
- C-3 role allowlist: DB role is `audit_app`, not master → `REVOKE DELETE, TRUNCATE` applies → tables can't be dropped
- C-4 hash chain: if attacker modifies a row, the chain breaks → next verifier run flags it
- Trigger `audit_log_block_hash_mutation`: UPDATE on hash or content columns is blocked at DB layer
- Column-level envelope: attacker can only SELECT ciphertext; decryption needs KMS + session context they don't have

### Scenario 2: Compromised JWT (stolen session cookie)

**Attacker:** can impersonate that user for session lifetime.

**Mitigations working:**
- 15-min JWT TTL → window closes fast
- WebAuthn step-up on sensitive ops → attacker can't approve admin actions without the user's hardware
- Encryption context on KMS decrypt binds to Access ID → attacker only sees what that user could see
- Audit log records every action under the real Access ID → attacker's actions traceable

### Scenario 3: Compromised Lambda code (supply chain attack)

**Attacker:** executes code with Lambda's IAM permissions.

**Mitigations working:**
- IAM resource-scoped: can only read `kms:Decrypt` on specific tenant CMK, only read specific Secrets Manager ARNs
- VPC egress allowlist blocks C2 → attacker can't exfil data
- GuardDuty alerts on unusual outbound patterns
- Session attestation: `kms:Decrypt` requires valid session context → even with the Lambda role, no plaintext without an active user session

### Scenario 4: Insider threat (rogue Fred — pure hypothetical)

**Attacker:** has admin access AND intent.

**Mitigations working:**
- All admin ops logged to append-only audit chain (AU-10 non-repudiation)
- Dead man's switch CMK deletion requires multi-party approval → can't destroy evidence alone
- Security Hub findings replicated to Sandra's account for independent review (pending setup)
- Cognito MFA on admin enables forensic traceability

### Scenario 5: Ransomware on local dev machine

**Attacker:** encrypts Fred's laptop, holds for ransom.

**Mitigations working:**
- No GovCloud credentials on disk (CloudShell-only workflow per tonight's hosting policy)
- Repo on GitHub (origin) with push protection
- `_shared/secrets-setup.md` recipe can rebuild entire RDS secret ecosystem from scratch
- Lambda zips rebuildable from branch via GH Actions

---

## Implementation roadmap

Not to be done all at once. Order by business impact.

| Priority | Item | Effort | Impact |
|---|---|---|---|
| P0 | Finish audit CRITICAL fixes (C-4 shipped; C-5 tomorrow) | ~4h | Unblocks demo-to-customer path |
| P0 | Switch RDS to customer-managed KMS CMK | 4h | Tier 1 baseline |
| P1 | Per-tenant KMS CMK provisioning | 1 week | Tier 2 blast radius |
| P1 | Per-Lambda security groups + VPC endpoints | 2 days | Micro-segmentation |
| P1 | WebAuthn step-up on admin ops (frontend + backend) | 1 week | Continuous verification |
| P2 | Column-level envelope encryption (audit_log.details first) | 1 week | Tier 3 attestation |
| P2 | CloudTrail → Athena dashboards | 3 days | Visibility |
| P2 | GuardDuty + Security Hub | 1 day | Alerting |
| P2 | Audit chain nightly verifier Lambda | 1 day | AU-9 continuous proof |
| P3 | KMS External Key Store (XKS) option | 2 weeks | Premium customer capability |
| P3 | Tier 4 client-side encryption | 3 weeks | TS/SCI capability |

**Total P0 + P1**: ~3 weeks. **Total through P2**: ~7 weeks. **Everything through P3**: ~3 months.

The right sequence: finish audit fixes this week → RDS CMK + micro-segmentation next week → per-tenant CMK + WebAuthn step-up week after → column encryption following that.

---

## Decisions still open

1. **Per-tenant CMK rotation cadence?**
   - **Recommended: annual auto-rotation enabled on every tenant CMK.** Rotation is transparent (old-key DEKs still decrypt via automatic multi-key fallback).

2. **Mass-decrypt GuardDuty threshold?**
   - **Recommended: > 100 decrypts/min by a single principal.** Tune after observing baseline.

3. **Dead man's switch backup contact?**
   - **Recommended: Sandra Ballard (COO + spouse + co-owner).** Documented in Trust papers.

4. **Should the audit log entry_hash value be sent to the client on GET?**
   - **Shipped tonight: YES.** Enables client-side independent chain verification. Trade-off is minor: client can observe the hash values, but they're cryptographically inert (you can't forge an entry from them).

5. **KMS XKS now or later?**
   - **Later.** Premium capability, no customer has asked yet. Document the design; build when one asks.

6. **Session re-prompt on EVERY tab-switch?**
   - **No.** Standard 15-min JWT expiry with WebAuthn step-up on sensitive ops is enough. Over-prompting erodes user trust and leads to tap-fatigue.

---

## Changelog

- **2026-12-12** — Initial draft. Zero Trust governing principles + three-tier envelope encryption + micro-segmentation + continuous verification + dead man's switch + attack scenarios. P0 items underway (C-4 shipped; C-5 pending). Document is authoritative for all downstream security architecture decisions.
