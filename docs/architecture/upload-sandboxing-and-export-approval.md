# CSRMFC AI — Upload Sandboxing & Export Approval

**Status:** Design, chapter under `zero-trust-and-encryption-v2.md`
**Scope:** All file ingress (uploads) and egress (exports) through CSRMFC AI
**Author:** Fredrick Ballard (CTO, BIS3 LLC) + architectural review
**Date:** 2026-12-12
**Target compliance:** FedRAMP High, CMMC L3, NIST SP 800-53 Rev 5 SI-3, SI-7, SI-10, MP-5, MP-6, AC-21, AU-10

---

## Why this document exists

Two surfaces create the largest external attack vectors on CSRMFC AI:

1. **Uploads** — users submit `.nessus`, STIG XCCDF, SCAP, CSV, PDF files that
   the system parses and uses to generate POAMs, score SPRS, etc. A maliciously
   crafted file is a direct injection path into the backend.
2. **Exports** — reports leaving the system contain CUI-adjacent information.
   An uncontrolled export is a confidentiality breach.

Both must be sandboxed (uploads) and gated (exports). This chapter is the
design for both.

---

## Part 1 — Upload sandboxing

### Threat model

The scan files CSRMFC AI ingests are structured but not inherently trusted.
Threats to defend against:

| Threat | Vector | Mitigation layer |
|---|---|---|
| XXE / XML external entity injection | `.nessus`, XCCDF XML | Parser hardening (defusedxml in Python) + XSD validation |
| Billion-laughs entity expansion | XML | defusedxml + entity expansion limits |
| Zip bombs | ZIP-based uploads (SCAP bundles, future OSCAL bundles) | Decompression ratio cap (< 100:1) + uncompressed size cap |
| Oversized files (resource exhaustion) | Any format | Per-upload-type size cap enforced at API Gateway + Lambda |
| Embedded malware (macros, executable code) | PDF, Word | ClamAV scan on every upload |
| SQL injection via field content | CSV values, XML text nodes | Parameterized queries throughout handlers (already in place) |
| Stored XSS via field content | Anywhere a parsed value renders in the frontend | Server-side sanitization + CSP headers |
| Path traversal in filename | Filename metadata | Server generates its own file key; user-provided filename never used for disk path |
| Content-type spoofing | `Content-Type` header mismatch with actual bytes | Magic-byte sniff (python-magic) after upload, independent of client-sent type |
| Polyglot files (HTML in PDF, JS in image) | Any format | Format signature strict-match + content scanner |
| Timing attacks on file processing | Varying parse times leak content | Fixed-timeout processing + random jitter in response |

### Four-layer defense pipeline

```
     Client                     API Gateway                 Quarantine Lambda                    Processing Lambda
       │                            │                               │                                      │
       │─ File + metadata ─────────>│                               │                                      │
       │  (presigned POST to S3)    │                               │                                      │
       │                            │                               │                                      │
       │                            │─ Size + MIME + token check ──>│                                      │
       │                            │                               │                                      │
       │                            │                               │─ Magic-byte sniff                    │
       │                            │                               │─ ClamAV scan                         │
       │                            │                               │─ Format signature                    │
       │                            │                               │─ XSD/schema validation               │
       │                            │                               │─ Decompression safety                │
       │                            │                               │─ Content sanitization                │
       │                            │                               │                                      │
       │                            │                               │                                      │
       │                            │                               │     ────────── if pass ─────────>    │
       │                            │                               │                                      │
       │                            │                               │     ─── if fail: quarantine ────>    │
       │                            │                               │                                      │
       │                            │                               │                             ┌────────┴────────┐
       │                            │                               │                             │ parse + extract  │
       │                            │                               │                             │ insert to RDS   │
       │                            │                               │                             │ emit AU-2 event │
       │                            │                               │                             └─────────────────┘
```

#### Layer 1 — Client-side (UX, not security)

Fast feedback so users don't waste bandwidth on obviously bad files.
**Never trusted** — these checks are for UX only; every one must be
repeated server-side.

- File extension whitelist per uploader (`.nessus`, `.xml`, `.xccdf`, `.scap`,
  `.csv`, `.pdf`, `.docx`)
- Browser-reported MIME check against extension
- File size preflight (reject > N MB before upload starts)
- Visible warning: "This file will be scanned for malware and structural
  integrity before processing. Scans take 10-30 seconds."

Implementation: `src/components/FileUploader.jsx` with validation hooks.

#### Layer 2 — Edge (API Gateway)

Policy-level checks before the upload reaches a Lambda.

- Max request size: 50 MB (per-route configurable; `.nessus` files can be
  large, OSCAL bundles larger)
- `Content-Type` must be in allowlist per endpoint
- Cognito JWT required and verified (standard pattern)
- API throttling: 10 uploads per user per minute, 100 per tenant per hour
- Request validator against upload schema (JSON payload for the metadata,
  file reference as presigned S3 key)

**Why presigned S3 POST instead of base64-in-JSON?**
Keeps large uploads off the Lambda event payload (6 MB limit) and lets the
quarantine bucket apply its own policies before a Lambda ever executes. The
upload goes direct from browser → S3; the Lambda is told only "something
landed at key X".

#### Layer 3 — Quarantine Lambda (SI-3, SI-7, SI-10)

Dedicated `bis3-defense-upload-sandbox` Lambda. Runs in its own security
group with NO egress except KMS, Secrets Manager, VPC endpoints, and the
S3 quarantine bucket. **No RDS access.** No direct internet.

Trigger: S3 PUT event on `s3://csrmfc-uploads-quarantine-<tenant>/`.

**Pipeline steps:**

1. **Fetch object metadata** (not content yet). Check size, uploader tag,
   target processing type.
2. **Download to Lambda /tmp/** (max 10 GB in /tmp, but quarantine is capped
   much lower).
3. **Magic-byte sniff** using `python-magic`. Compare against declared
   content-type AND against the processing-type schema. Mismatch → quarantine.
4. **ClamAV scan** via Lambda layer. Signature database refreshed daily by
   a scheduled Lambda. Infected → quarantine + alert + email the uploader
   (PII-safe message).
5. **Format validation:**
   - `.nessus`: parse with `defusedxml.ElementTree` against Nessus XSD. Reject
     if XSD validation fails or if any external entity is referenced.
   - XCCDF: same pattern, against NIST XCCDF XSD.
   - SCAP: ZIP structure validation, decompression ratio check, then XCCDF
     + OVAL inner validation.
   - CSV: UTF-8 encoding, header row matches expected schema, row count
     bounded, each cell under per-column max-length.
   - PDF: `pypdf` with `strict=True`, reject if JavaScript actions present,
     reject if password-protected (can't scan), reject if embedded attachments.
   - Word: reject macro-enabled (`.docm`) entirely; `.docx` only, sanitized
     with `python-docx`.
6. **Content sanitization:**
   - XML text nodes normalized (strip leading/trailing whitespace, limit length)
   - CSV cell values HTML-escaped before storage (defense in depth; frontend
     uses React which escapes by default, but belt-and-suspenders)
   - EXIF stripped from images
   - Filenames replaced with server-generated UUID + canonical extension
7. **Hash + record:**
   - SHA-256 of original bytes recorded in `upload_audit` table along with
     uploader Access ID, decision outcome, file metadata
   - If passed: move object to `s3://csrmfc-uploads-processed-<tenant>/`
   - If failed: object stays in quarantine; original uploader can see status
     but cannot retrieve the raw file
8. **Hand off to processing Lambda** via S3 event on the processed bucket.
   Processing Lambda has no visibility into quarantine bucket.

**Emit AU-2 event for every upload** (pass, fail, infected, malformed, oversized)
with full forensic metadata.

**Quarantine retention:** 30 days for failed uploads (investigation window),
after which an S3 lifecycle rule deletes them. Security team can hold longer
via manual bucket policy if an investigation is open.

#### Layer 4 — Processing Lambda

Runs in its own security group. Read-only access to the processed bucket,
INSERT access (via the per-role C-3 fix) to the appropriate tables. Parses
the already-validated file and extracts the data. If the processing Lambda
encounters an unexpected structure, it fails closed (no partial inserts)
and emits an alert — because the validator should have caught this.

### Per-upload-type size + validation matrix

| Type | Max size | Schema validation | Special checks |
|---|---|---|---|
| `.nessus` | 50 MB | Nessus XSD | defusedxml, no external entities |
| XCCDF XML | 25 MB | NIST XCCDF XSD | Same as above |
| SCAP ZIP | 100 MB | ZIP structure + contents | Decompression ratio < 100:1, inner XSD |
| POAM CSV | 10 MB | Header allowlist, row schema | UTF-8, cell length caps |
| OSCAL JSON | 10 MB | OSCAL JSON Schema | depth limit, member count limit |
| PDF (evidence) | 25 MB | PDF structure | No JS, no attachments, no passwords |
| DOCX (SSP evidence) | 25 MB | OOXML schema | No macros, no OLE objects, no external refs |
| Image (badge, photo) | 5 MB | Magic bytes match | EXIF strip, dimension check |

### Encryption of uploaded files

- At rest in both buckets: SSE-KMS with the per-tenant CMK (Tier 2 from the
  parent doc).
- Bucket policy: `aws:SecureTransport=true` required, `s3:x-amz-server-side-encryption=aws:kms` required.
- Access logging: all S3 GetObject + PutObject logged to CloudTrail, replicated
  to the central audit log.

### Error UX

When a file is quarantined, the user sees:

```
Your file "nessus-scan-2026-12.nessus" failed intake validation.

Status: QUARANTINED
Reason: [sanitized short reason, e.g. "File contained content that failed
         structural validation"]
Reference: Q-20261213-038291

Our security team has been notified. If you believe this is an error,
contact your ISSM with the reference number.

The file has not been added to the system and no data was extracted.
```

**Do not reveal to the user which specific check failed** — that would
help an attacker iterate. The security team can see the detailed reason
via the admin console.

---

## Part 2 — Export approval workflow

### Threat model

Exports are the primary way CUI leaves the system boundary. Without
authorization, export is a confidentiality failure:

| Threat | Mitigation |
|---|---|
| User exports data they shouldn't (role escalation) | Approval workflow for most exports |
| User exports and ex-filtrates to personal email | Short-lived signed URLs + audit trail |
| Bulk scraper hits the API | Rate limiting + anomaly detection |
| Approver rubber-stamps every request | Approval review UI shows what's being exported; audit log of every approval |
| Attacker intercepts signed URL | URL expires in 10 minutes; one-time-use token; IP binding |

### The workflow

```
Requester                      System                           Approver (ISSO or ISSM)
   │                              │                                   │
   │─ Request export ────────────>│                                   │
   │  (item type, scope,          │                                   │
   │   justification)             │                                   │
   │                              │                                   │
   │                              │─ Create export_request row ───────│
   │                              │   status = pending                │
   │                              │   emit AU-2                       │
   │                              │                                   │
   │                              │─ In-app notification + email ────>│
   │                              │                                   │
   │<─ "Request submitted,       │                                   │
   │   awaiting approval"         │                                   │
   │                              │                                   │
   │                              │                                   │─ Review in admin console
   │                              │                                   │  See: who, what, why,
   │                              │                                   │  export preview, size
   │                              │                                   │
   │                              │<─ Approve (w/ notes) or deny ────│
   │                              │   WebAuthn step-up required       │
   │                              │                                   │
   │                              │─ Generate export file             │
   │                              │   (encrypted in processed bucket) │
   │                              │─ Create signed URL                │
   │                              │   (10 min TTL, one-time)          │
   │                              │─ emit AU-2 approval + generation  │
   │                              │                                   │
   │<─ Email: "approved, link"    │                                   │
   │                              │                                   │
   │─ Download via signed URL ───>│                                   │
   │                              │─ Record download timestamp        │
   │                              │─ Invalidate URL                   │
   │                              │─ emit AU-2 download               │
```

### Export types and approval requirements

| Export | Requires approval | Approver roles | SCA special case |
|---|---|---|---|
| Full tenant audit log | YES | ISSO + ISSM (dual approval) | Can self-export |
| SPRS score PDF for single system | YES | ISSO or ISSM | Can self-export |
| eMASS POA&M CSV v3.1 (full) | YES | ISSM only | Can self-export |
| eMASS POA&M CSV (single POAM) | YES | ISSO or ISSM | Can self-export |
| STIG evidence package | YES | ISSM only | Can self-export |
| OSCAL SSP | YES | ISSM only | Can self-export |
| SCA assessment report | **SCA role bypass** | — | **Standing authorization** |
| Admin user list (admin tool) | YES | ISSM only | Not applicable |
| CloudTrail archive (ops) | YES | ISSM + Security role | Not applicable |

**SCA bypass justification:** A Security Control Assessor's job is to assess.
Requiring approval from ISSM to export the assessment the SCA just performed
creates a conflict of interest (ISSM approves their own evaluation). SCA
gets standing authorization to export SCA reports, but every such export
is still logged with elevated visibility (notification to ISSM + ISSO on
every SCA export, even though approval isn't blocking).

### Approval UX

ISSO/ISSM sees in their admin console:

```
┌──────────────────────────────────────────────────────────┐
│ Export Approval Required                                  │
│                                                           │
│ Requester:       admin@ballardis3.com (Access: agent-...) │
│ Role:            ISSO                                     │
│ Export type:     eMASS POA&M CSV v3.1                     │
│ Scope:           All POAMs for system F-35-FTN            │
│                  12 POAMs × 26 columns                    │
│ Estimated size:  ~18 KB                                   │
│ Justification:   "Quarterly review package for Q4-2026   │
│                   CCB meeting on 2026-12-18."             │
│ Requested at:    2026-12-13 10:42:17 CT                   │
│                                                           │
│ [ Preview Export ]                                        │
│                                                           │
│ Approver notes (required):                                │
│ [ __________________________________________ ]            │
│                                                           │
│   [ Deny ]                           [ Approve ]          │
│                                                           │
│ Note: Approval requires your YubiKey or CAC tap.          │
└──────────────────────────────────────────────────────────┘
```

Key UX principles:
- **Preview visible before approval.** Approver sees a sample of the data,
  size estimate, and scope. Blind approval is the enemy.
- **Justification is a required field at request time AND at approval time.**
  Both are stored in the audit log.
- **WebAuthn step-up on the approval action itself.** An approver's session
  cookie alone cannot approve. They must physically tap.

### Export generation

After approval, a dedicated `bis3-defense-export-generator` Lambda produces
the file:

1. Reads the request's scope + type
2. Pulls data from RDS (scoped to the tenant, filtered to the specific items)
3. Formats per the export type (CSV, PDF, OSCAL JSON, STIG XCCDF)
4. **Encrypts the file with the per-tenant CMK** before writing to S3
5. Creates a signed URL (10 min TTL, one-time use via DynamoDB token table)
6. Emails requester
7. Emits AU-2 event with request_id, approval_id, file hash, URL hash

### The one-time-use signed URL mechanism

Plain S3 signed URLs are not one-time use. We layer one on top:

```
export_tokens table
┌──────────────┬─────────────────────────────────────────┐
│ token_id     │ UUID; public URL contains this          │
│ request_id   │ Links to export_request                 │
│ s3_object    │ Where the file lives                    │
│ created_at   │                                         │
│ expires_at   │ 10 min after approval                   │
│ used_at      │ NULL until first redeem                 │
│ used_from_ip │ For audit                               │
└──────────────┴─────────────────────────────────────────┘
```

The download URL is `https://api.csrmfc.com/exports/download?token=<uuid>`.
The downloader Lambda validates: token exists, not expired, not used, caller
JWT matches the request's requester. If valid, generates a short-lived S3
signed URL (60 sec) and returns 302 redirect. Marks token as used.

### Rate limiting + anomaly detection

- Per requester: max 10 export requests per day
- Per tenant: max 100 export requests per day
- Anomaly: > 5 approved exports to the same requester in 1 hour triggers
  a GuardDuty alert

### Retention of generated export files

- Encrypted file in S3: 48 hours, then S3 lifecycle rule deletes it
- Database row in `export_request`: retained indefinitely (audit evidence)
- Audit log entries: retained per the system's audit retention policy

---

## Compliance controls satisfied

| Control | Upload sandboxing | Export approval |
|---|---|---|
| **SI-3** Malicious code protection | ClamAV scan on every upload | — |
| **SI-7** Software/firmware/info integrity | Hash recorded; XSD validation | Export file hash recorded |
| **SI-10** Input validation | Multi-layer validation pipeline | Request params validated |
| **SC-28** Protection at rest | Encrypted in quarantine + processed buckets | Encrypted in exports bucket |
| **AC-21** Information sharing | — | Approver + justification |
| **AU-2** Audit events | Every upload decision logged | Every request + approval + download logged |
| **AU-10** Non-repudiation | Uploader Access ID bound to event | Approver Access ID bound to decision |
| **MP-5** Media transport | — | Signed URL + one-time use + encrypted file |
| **MP-6** Media sanitization | Lifecycle rule deletes quarantined files | Lifecycle rule deletes exported files |
| **IR-4** Incident handling | Infected file → security notification | Export of suspicious scope → alert |
| **AT-2** Security awareness training | Quarantine UX teaches users about the control | Approval workflow surfaces CUI handling |

---

## Open decisions

1. **ClamAV layer or ClamAV container?**
   - **Recommended: Lambda layer for simplicity.** Daily refresh via scheduled Lambda. Signatures ~250 MB fits in layer limit.
   - If scan volume grows: move to a dedicated ECS Fargate container with persistent signature database.

2. **Quarantine failure notification: user, ISSM, both?**
   - **Recommended: both.** User sees sanitized "QUARANTINED" message. ISSM gets detailed reason + file hash for investigation.

3. **How long does a signed download URL stay valid?**
   - **Recommended: 10 minutes to first tap, one-time use.** Balances UX (email delivery may take minutes) with security (minimizing interception window).

4. **Does dual approval (ISSO + ISSM) apply to any export?**
   - **Recommended: only for full tenant audit log.** Everything else is single-approver. Dual approval creates friction that erodes correct behavior.

5. **SCA export shortcut: notification to ISSM + ISSO?**
   - **Recommended: yes, but not blocking.** Email notification only, no approval required. Keeps the SCA's independence while preserving oversight.

6. **Can a requester cancel a pending request?**
   - **Recommended: yes, until approved.** Cancellation is itself an audited event.

7. **Should uploads from non-authenticated sources ever be allowed?**
   - **Recommended: no, never.** Every upload requires a valid Cognito session even if the user is uploading a public dataset — because the session ties the upload to their Access ID for AU-10.

---

## Implementation effort

| Item | Effort |
|---|---|
| Upload presigned POST flow | 2 days |
| Quarantine Lambda scaffold (no ClamAV yet) | 2 days |
| ClamAV layer + daily refresh | 2 days |
| Per-upload-type validators (Nessus, XCCDF, CSV, PDF) | 5 days |
| Processing Lambda handoff | 1 day |
| Upload UX in frontend | 2 days |
| Export request DB model + Lambda | 2 days |
| Export approval admin UI | 3 days |
| Signed-URL token service | 2 days |
| Export generator Lambdas (one per type) | ~8 days total |
| Rate limiting + GuardDuty alerts | 2 days |

**Total: ~6 weeks of focused work.** Can run in parallel with auth-v2
rollout and the other roadmap items in the governing architecture doc.

---

## Related documents

- `zero-trust-and-encryption-v2.md` — governing architecture
- `auth-v2-access-id.md` — authentication surface (Access ID + WebAuthn)
- `../hosting-policy.md` — GovCloud boundary
- `../demo-mode.md` — segregated non-prod builds
- `../audits/SECURITY-AUDIT-20261212.md` — baseline findings

## Changelog

- **2026-12-12** — Initial draft. Four-layer upload sandbox pipeline. Export
  approval workflow with SCA standing authorization. Compliance mapping.
  Open decisions pending Fred's input.
