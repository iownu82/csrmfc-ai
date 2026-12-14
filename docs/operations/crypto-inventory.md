# Cryptographic Inventory & Post-Quantum Transition Plan

**System:** CSRMFC AI (BIS3 Defense Platform)
**Impact level target:** FedRAMP High / DoD CC SRG IL4-5 / CMMC L3
**Document owner:** Fredrick Ballard (CyberSME), CTO BIS3 LLC
**Last reviewed:** 2026-12-14
**Review cadence:** Quarterly (first Monday of Jan / Apr / Jul / Oct)
**Related controls:** NIST SP 800-53 Rev 5 — SC-8, SC-12, SC-13, SC-17, SI-7

---

## 1. Purpose

This document inventories every cryptographic primitive in use across the CSRMFC AI stack, classifies each as quantum-safe or quantum-vulnerable, and sets migration target dates against NSA CNSA 2.0 (National Security Memorandum NSM-10) and NIST PQC guidance.

The operative threat model is **"Harvest Now, Decrypt Later"** (HNDL): an adversary records today's encrypted traffic or data, retains it, and decrypts it once a cryptographically relevant quantum computer (CRQC) exists. Data with confidentiality lifetime exceeding the estimated CRQC arrival window (2030-2040) is at risk today even though the compute does not yet exist.

AI/ML tools do not break symmetric cryptography. The quantum transition addresses asymmetric primitives (key establishment, digital signatures) which Shor's algorithm breaks in polynomial time on a CRQC. Grover's algorithm halves the effective security bits of symmetric primitives, which is addressed by keysize selection, not algorithm replacement.

---

## 2. Cryptographic Primitive Inventory

### 2.1 Asymmetric primitives (quantum-vulnerable)

| Use case | Primitive | Where used | AWS-provided? | Migration target | Owner |
|---|---|---|---|---|---|
| TLS termination — public endpoints | RSA-2048 / ECDSA P-256 (negotiated) | API Gateway (y9p5p1c8te, feoc1mj5m2, vtzt5f5l1j), ACM-issued ALB certs if any | Yes (ACM) | Follow ACM PQC rollout (expected 2027-2028) | AWS + CyberSME |
| JWT signing — Cognito-issued tokens | RS256 (RSA-2048) | Cognito user pool us-gov-west-1_0VaQnbcFH, API GW authorizer 60kl0x | Yes (Cognito) | Follow Cognito PQC rollout (no announced date) | AWS |
| Cognito SRP authentication | DH / modp (ephemeral session key) | Cognito USER_SRP_AUTH flow | Yes (Cognito) | Follow Cognito PQC rollout | AWS |
| Secrets Manager master key wrap | AES-256-GCM + KMS asymmetric envelope (RSA-2048 under the hood) | KMS alias/bis3-defense-platform (key 411e2a90-f2f3-47fa-bde6-2bea979bc9bf) | Yes (KMS) | Enable hybrid ML-KEM on KMS APIs when AWS GA's it in GovCloud | CyberSME |
| SSH to EC2 bastion | RSA-4096 or ED25519 key pair | Bastion SSM sessions (short-lived role) | User-managed | Rotate to ED25519 if still RSA; adopt hybrid once OpenSSH 10+ widely deployed (~2028) | CyberSME |
| GitHub Actions OIDC → AWS | RSA-2048 (GitHub's OIDC provider signing key) | Workflow role assumption | Yes (GitHub) | Follow GitHub OIDC PQC rollout | GitHub |
| Terraform state S3 server-side encryption key wrap | KMS (RSA envelope beneath AES-256) | tfstate bucket | Yes (KMS) | Same as Secrets Manager | AWS |
| Internal mTLS (future) | not yet deployed | (planned for pod-to-pod) | N/A | Deploy with hybrid X25519+ML-KEM from day one | CyberSME |

### 2.2 Symmetric primitives (quantum-safe at current key sizes)

| Use case | Primitive | Key size | Grover effective bits | Status | Action |
|---|---|---|---|---|---|
| S3 SSE (audit archive, tfstate, config) | AES-256-GCM | 256 | 128 | **Safe** | No change |
| RDS at-rest encryption | AES-256 | 256 | 128 | **Safe** | No change |
| Secrets Manager secret body | AES-256-GCM | 256 | 128 | **Safe** | No change |
| Lambda environment variable encryption | AES-256 | 256 | 128 | **Safe** | No change |
| SQS DLQ server-side encryption | AES-256 | 256 | 128 | **Safe** | No change |
| SNS alarms topic encryption | AES-256 | 256 | 128 | **Safe** | No change |
| CloudWatch Logs encryption | AES-256 | 256 | 128 | **Safe** | No change |
| TLS 1.3 record layer (post-handshake) | AES-256-GCM / ChaCha20-Poly1305 | 256 | 128 | **Safe** | No change |

### 2.3 Hash / MAC primitives (quantum-safe at current output sizes)

| Use case | Primitive | Output | Grover effective bits | Status | Action |
|---|---|---|---|---|---|
| Audit log tamper-evident hash chain | SHA-256 | 256 | 128 | **Safe** | No change |
| JWT alg claim (Cognito token integrity) | SHA-256 (via RS256) | 256 | 128 | Signature side vulnerable; hash side safe | See §2.1 JWT row |
| Session token HMAC | HMAC-SHA-256 | 256 | 128 | **Safe** | No change |
| Password hashing (Cognito — managed) | SRP (uses SHA-256 internally) | 256 | 128 | **Safe** | No change |
| Backup / snapshot integrity | SHA-256 | 256 | 128 | **Safe** | No change |

### 2.4 Cryptographically agile boundaries

Primitives selected via configuration (not hardcoded) today:

- Audit hash chain uses `hashlib.sha256()` — pluggable to SHA-384/512 by config change
- JWT library (`PyJWT` / `authlib`) accepts any registered JWA — can swap `RS256` → ML-DSA JWA once standardized (draft `MLDSA65` in IETF)
- TLS cipher suites negotiated at ALB listener policy — switch to a PQC-hybrid policy when AWS publishes one

Primitives hardcoded today (requires code change to migrate):

- (none identified — audit this at each quarterly review)

---

## 3. Migration Phases

### Phase 1 — Inventory & Crypto-Agility (2026 Q4 - 2027 Q1) — IN PROGRESS

- [x] This inventory document created
- [ ] Add SC-13 PQC transition entry to SSP risk register
- [ ] Verify no hardcoded algorithm names in application code (audit by Q1 2027 review)
- [ ] Subscribe to AWS Security Bulletins and KMS release notes
- [ ] Subscribe to NIST PQC project mailing list

### Phase 2 — Hybrid adoption (2027 Q3 - 2028 Q4)

Engage as AWS ships PQC in GovCloud — order of expected arrival:

- [ ] Enable hybrid ML-KEM on KMS API calls (one-flag change when GA)
- [ ] Enable hybrid X25519+ML-KEM on ALB listener policies
- [ ] Monitor ACM for PQC cert support
- [ ] Rotate bastion SSH keys to ED25519 if still RSA
- [ ] Deploy any new internal mTLS directly as hybrid (skip classical-only)

### Phase 3 — Signature replacement (2028 - 2030)

- [ ] Replace JWT RS256 with ML-DSA once authlib/PyJWT ship JWA support
- [ ] Monitor Cognito for PQC signature support
- [ ] Monitor GitHub OIDC for PQC migration

### Phase 4 — Classical deprecation (2030 - 2033)

- [ ] Disable classical-only cipher suites on all public endpoints
- [ ] Remove any remaining RSA/ECDSA code paths
- [ ] Verify alignment with CNSA 2.0 (NSS mandate Dec 2033)
- [ ] Verify alignment with FedRAMP PQC profile (expected 2031-2032)

---

## 4. Target NIST PQC Algorithms

| NIST FIPS | Algorithm | Replaces | Use |
|---|---|---|---|
| FIPS 203 | ML-KEM (Kyber) | RSA-KEM, ECDH | Key encapsulation / key establishment |
| FIPS 204 | ML-DSA (Dilithium) | RSA, ECDSA | Digital signatures (general) |
| FIPS 205 | SLH-DSA (SPHINCS+) | RSA, ECDSA | Digital signatures (stateless hash-based, higher assurance) |
| Draft | HQC | Backup to ML-KEM | Key encapsulation (diversification) |

**Policy:** Do not write custom PQC implementations. Do not experimentally integrate `liboqs` or similar research libraries into the production path. Adopt PQC only when delivered by:

1. AWS-managed services (KMS, ACM, ALB, Cognito, API Gateway)
2. FIPS 140-3 validated cryptographic modules
3. Mainstream TLS/SSH/JWT libraries that have passed public review (OpenSSL 3.5+, OpenSSH 10+, authlib ≥ PQC release)

---

## 5. Risks & Dependencies

- **AWS GovCloud lag** — PQC features typically arrive in commercial AWS 6-12 months before GovCloud. All target dates above assume GovCloud parity by end of the stated quarter; slip the project by that lag if parity is delayed.
- **CMMC / FedRAMP PQC mandate** — No published date yet. Expected to trail CNSA 2.0 by 1-2 years (2034-2035 for FedRAMP High). This project will adopt before the mandate.
- **Interoperability** — Hybrid modes negotiate down to classical if peer does not support PQC. No breaking change expected.
- **Performance** — ML-KEM/ML-DSA signatures and keys are 10-100x larger than RSA/ECDSA. Expect bandwidth and storage increases during the hybrid phase; this is quantified in §6 of each quarterly review.

---

## 6. SSP Text — SC-13 Cryptographic Protection (Post-Quantum Transition)

Ready for paste into eMASS / SSP control implementation statement:

> **SC-13 Cryptographic Protection — Post-Quantum Transition.** The CSRMFC AI system maintains a documented cryptographic inventory (ref: `docs/operations/crypto-inventory.md`) classifying each cryptographic primitive in use as quantum-safe or quantum-vulnerable per NIST PQC guidance and NSA CNSA 2.0 requirements. All symmetric primitives (AES-256, SHA-256, HMAC-SHA-256) are quantum-resistant at current parameters. Asymmetric primitives in use (RSA-2048, ECDSA P-256) are delivered by AWS-managed services (KMS, ACM, Cognito, API Gateway) within the FedRAMP-authorized AWS GovCloud boundary; the system does not implement custom cryptography. The system will adopt hybrid post-quantum key establishment (ML-KEM per FIPS 203) and post-quantum digital signatures (ML-DSA per FIPS 204, SLH-DSA per FIPS 205) upon general availability within AWS GovCloud, targeted for CY 2027-2028 for key establishment and CY 2028-2030 for signatures. Full classical-primitive deprecation is targeted no later than CY 2033 in alignment with NSA CNSA 2.0 National Security Systems requirements. The transition plan is reviewed quarterly. No "harvest now, decrypt later" risk acceptance is required for data classified Confidential and below within the system's FedRAMP High authorization boundary, as data is protected at rest by AES-256 (quantum-safe) and in transit by TLS 1.3 under AWS-managed certificates whose underlying asymmetric material can be rotated to PQC without system change.

---

## 7. References

- NIST SP 800-208 — Stateful Hash-Based Signatures
- NIST FIPS 203 — ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
- NIST FIPS 204 — ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
- NIST FIPS 205 — SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)
- NSA CNSA 2.0 — Commercial National Security Algorithm Suite 2.0
- NSM-10 — National Security Memorandum on Promoting United States Leadership in Quantum Computing (White House, May 2022)
- CISA PQC Initiative — <https://www.cisa.gov/quantum>
- OMB M-23-02 — Migrating to Post-Quantum Cryptography
- AWS Post-Quantum Cryptography — <https://aws.amazon.com/security/post-quantum-cryptography/>

---

## 8. Change log

| Date | Change | By |
|---|---|---|
| 2026-12-14 | Initial inventory and transition plan established | CyberSME |
