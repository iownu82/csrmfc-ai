# CSRMFC AI — Auth Architecture v2 (Access ID + Phishing-Resistant Credentials)

**Status:** Design, approved for prototyping.
**Author:** Fredrick Ballard (CTO, BIS3 LLC) + architectural review
**Date:** 2026-12-12
**Target compliance:** FedRAMP High, CMMC L3, DoD CC SRG IL4-IL5
**Target NIST SP 800-63-3 level:** AAL3 by default

---

## Why v2 — one-sentence summary

The v1 username/password+TOTP flow tops out at **AAL2** (NIST SP 800-63-3),
which does not satisfy FedRAMP High IA-2(12), CMMC L3 privileged-access
requirements, or DoD CC SRG IL5 authentication mandates. v2 moves every
authentication to **AAL3** (phishing-resistant, hardware-backed) and
separates identity from credential so the login identifier is not a
phishable attribute.

## The model

**Identity = opaque Access ID.** No user chooses their own username. No email
is used as login identifier.

**Credential = CAC or YubiKey 5 FIPS.** Both are acceptable factors — a user
authenticates by presenting either one (not both; both-required is reserved
for TS/SCI tier). The server-side mapping binds each Access ID to the user's
real identity (full name, email, role, tenant_id) AND to each registered
hardware credential's serial number.

**Credential distribution split:**
- **DoD users** (`.mil` email, government workstations): obtain CAC through
  their existing DoD channels (CAC issuance office, PIV middleware already
  installed). BIS3 does NOT provision CAC — we federate to their home DoD IdP
  so the user authenticates with CAC at their familiar identity provider and
  CSRMFC AI receives a SAML assertion.
- **Contractors, DIB partners, non-DoD federal users**: BIS3 ships a
  YubiKey 5 FIPS directly from inventory. Every shipped unit's serial
  number is logged at pick-and-pack, mapped to the user's Access ID
  before shipment, and that binding is a SCRM evidence record.

```
    Login UI
    ┌─────────────────────────────────────┐
    │  CSRMFC AI                          │
    │                                     │
    │  Access ID                          │
    │  [ agent-7Z3K9F-NMQ             ]   │   ← what the user types
    │                                     │
    │  [       Authenticate          ]    │   ← triggers WebAuthn prompt
    │                                     │
    │  Lost access? Contact your ISSM.    │
    └─────────────────────────────────────┘

    WebAuthn prompt (browser native, after Access ID submit)
    ┌─────────────────────────────────────┐
    │  Insert your security key or CAC    │
    │  and follow the prompts.            │
    │  [      Use CAC         ]           │
    │  [      Use YubiKey     ]           │
    └─────────────────────────────────────┘
```

## Threat model deltas vs. v1

| Threat | v1 defense | v2 defense |
|---|---|---|
| Phishing landing page captures creds | Depends on user noticing fake domain | WebAuthn origin-bound — stolen tokens are useless on an attacker site |
| Email enumeration (LinkedIn → login) | Login = email, so trivially known | Login = Access ID, not published anywhere |
| Credential stuffing from leaked DBs | TOTP partially blunts; still needs lockout | No password exists; stuffing is inert |
| Weak-password reuse | Policy + rotation | No user-chosen password; eliminated |
| TOTP relay / real-time MitM | MFA fatigue / push bombing possible | FIDO2 signature is bound to the real origin |
| Insider admin reviews all usernames | Insider sees emails + roles | Insider sees Access IDs; name resolution is an auditable action |
| User loses second factor | Admin reset via helpdesk | PIV-equivalent rebinding process (formal, auditable) |

## Access ID format

**Decision anchor — OPEN:** Pick one of these formats and commit to it in v2.0.
Changing the format later = user-facing disruption.

**Recommended: role-prefix + base32 with two groups.**

```
agent-7Z3K9F-NMQ      (ISSO/ISSM/user roles)
admin-K8N4PX-F3T      (SysAdmin / platform operators)
audit-M2W7JQ-R9L      (Auditors / assessors)
svc-H5D3BN-K8P        (Service / machine identities)
```

- Prefix: fixed role tier (**agent**, **admin**, **audit**, **svc**)
- Core: 6 chars from base32 alphabet (`A-Z` excluding `I,L,O` and `2-9` excluding `0,1`) — 2^30 ≈ 10^9 combinations per prefix
- Tail: 3 chars same alphabet — collision guard + prevents prefix-only typo matches

Properties:
- 9 content chars × ~32 = ~45 bits entropy → non-enumerable
- Fixed-width, easy to type, easy to validate (`^(agent|admin|audit|svc)-[A-Z2-9]{6}-[A-Z2-9]{3}$`)
- Prefix is NOT a privilege grant — permissions come from Cognito claims. Prefix is a hint only.
- Users with multiple roles get multiple Access IDs (keeps credentials scoped)

**Why not three words (`brave-copper-swallow`)?**
More memorable but federal users already live with EDIPI, CAC serials,
DFAS IDs. Alphanumeric blends in and looks official. Three-word is
better for consumer-facing product.

## Provisioning flow

```
Admin                System                    User
  │                     │                        │
  │─ Create user ──────>│                        │
  │  (name, email,      │                        │
  │   role, tenant)     │                        │
  │                     │                        │
  │                     │─ Generate Access ID ──┐│
  │                     │  Check uniqueness     ││
  │                     │  Create Cognito user  ││
  │                     │  Random server pwd    ││
  │                     │<─────────────────────┘│
  │                     │                        │
  │                     │─ Enrollment token ────>│  (signed email or in-person)
  │                     │  + instructions        │
  │                     │                        │
  │                     │<─ First login ────────│
  │                     │   with Access ID       │
  │                     │   + enrollment token   │
  │                     │                        │
  │                     │─ WebAuthn register ──> │
  │                     │   (user presents       │
  │                     │    CAC or YubiKey)     │
  │                     │                        │
  │                     │─ Enrollment complete ─>│
  │                     │                        │
  │<─ AU-2 provisioning │                        │
  │  event logged       │                        │
```

## Authentication flow (steady state)

1. User visits `https://app.csrmfc.com/login`
2. Enters Access ID (format validated client-side + server-side)
3. Client calls `/auth/webauthn/start` with Access ID
4. Server looks up Access ID, returns WebAuthn challenge bound to registered credentials
5. Browser prompts for authenticator (CAC via middleware or YubiKey via USB)
6. User taps / inserts + enters PIN
7. Authenticator signs challenge with private key never leaving hardware
8. Client sends assertion to `/auth/webauthn/verify`
9. Server validates signature → issues Cognito ID + access tokens (ID token is sent in Bearer per C-2 fix)
10. Client stores tokens in-memory (NOT localStorage — session only)
11. Session timeout = 15 min idle (AC-12), 8 hr absolute (AC-12(1))

## Account recovery

**Lost single factor (user has only YubiKey OR only CAC):** Admin resets enrollment via admin console → user re-enrolls with remaining factor. AU-2 event logged.

**Lost both factors:** Formal PIV-rebinding process:
1. User contacts ISSM through verified channel (phone number on record, not email)
2. ISSM verifies identity via out-of-band challenge (challenge/response stored at enrollment, OR in-person verification)
3. ISSM initiates re-enrollment in admin console → fresh enrollment token sent
4. User presents new CAC / YubiKey → enrolls → done
5. AU-10 event logged with ISSM's actor_id, justification text (required field)

**Lost Access ID itself:** Admin console "Lookup by Email" → ISSM retrieves Access ID → sends via signed email. This operation is itself audited (every Access-ID lookup = AU-2 event).

## Supply chain / serial tracking (SCRM)

CSRMFC AI distributes YubiKey 5 FIPS hardware tokens directly to contractors
and non-DoD federal users. Every unit shipped is tracked from vendor receipt
through end-of-life. This gives us a NIST SP 800-161 (Supply Chain Risk
Management) evidence story that a 3PAO or customer architect reviews during
assessment.

### Tracking record per YubiKey unit

```
yubikey_inventory
┌────────────────────┬─────────────────────────────────────────┐
│ serial_number      │ Vendor-printed on the device (unique)   │
│ vendor_batch       │ Shipment / PO batch number from Yubico  │
│ received_date      │ When BIS3 took possession               │
│ received_by        │ Access ID of the BIS3 person receiving   │
│ fips_cert_at_receipt│ FIPS cert # valid at receipt (4079 etc) │
│ status             │ in_stock | assigned | in_use | returned | │
│                    │ compromised | destroyed                  │
│ assigned_to        │ Access ID of the intended user (nullable)│
│ shipped_to_date    │ Date of outbound shipment               │
│ shipped_to_address │ Address on file for the recipient        │
│ shipping_carrier   │ UPS / FedEx / DHL                       │
│ tracking_number    │ Carrier tracking number                 │
│ activation_date    │ When WebAuthn first registered this key │
│ last_auth_date     │ Last successful WebAuthn authentication  │
│ revoked_date       │ When Cognito removed the credential     │
│ revoked_reason     │ lost | compromised | personnel_change   │
│                    │ | rotation_policy | end_of_life         │
└────────────────────┴─────────────────────────────────────────┘
```

Backing store: dedicated `yubikey_inventory` RDS table (migration
`005_yubikey_inventory.sql` pending). Only platform operators (admin
role) can write; ISSMs can read their own tenant's entries.

### Serial-to-Access-ID binding

At shipment time (BIS3 fulfillment):
1. Pull unit from stock, scan serial
2. Admin-console action "Assign YubiKey": scan serial, select Access ID
3. System sets `assigned_to = <access_id>`, `status = assigned`,
   `shipped_to_date = today`, logs AU-2 "yubikey.assigned"
4. Enrollment token emailed to user (if contractor) or delivered in-person
   (federal contract requires)
5. User enrolls on first login → `activation_date` set, `status = in_use`

The binding is **recorded before the hardware leaves BIS3 possession**.
If a key is intercepted in transit, the serial is already locked to a
specific Access ID — an attacker who enrolls a different Access ID on
the same device fails because the binding check rejects them.

### Revocation

- **Lost / stolen**: user reports → ISSM sets `status = compromised`,
  `revoked_date = now`. Cognito WebAuthn credential deleted. All active
  sessions for that Access ID terminated. New YubiKey shipped with a new
  serial bound to the same Access ID.
- **Personnel change**: user leaves → `status = returned` (if physical
  return) or `status = compromised` (if not recovered). Same Cognito
  revocation path.
- **Rotation policy**: every 36 months (per FIPS 140-2/3 key lifecycle
  guidance), issue a new YubiKey, retire the old one with
  `status = end_of_life`.

### Compliance controls satisfied

| Control | Evidence from serial tracking |
|---|---|
| **SA-12** SCRM policy | yubikey_inventory table + this document |
| **SA-12(1)** Acquisition strategies | Direct Yubico purchases, batch tracked |
| **SA-12(2)** Supplier reviews | Yubico TAA+FIPS certs filed per batch |
| **SA-12(8)** Use of all-source intelligence | Vendor security advisories monitored |
| **SA-14** Criticality analysis | Hardware authenticator = critical; this evidence binder |
| **CM-8(1)** Information system component inventory | yubikey_inventory is a sub-inventory |
| **MA-3** Maintenance tools | Serial-to-user binding IS the tool |
| **MP-5** Media transport | shipping_carrier + tracking_number columns |
| **PE-16** Delivery and removal | shipped_to_date + shipped_to_address |
| **AU-10** Non-repudiation | serial → access_id → audit actor_id chain |

### Dev-team YubiKey assignment (starter list)

To be filled in after first buy:
```
Fredrick Ballard (ISSM/CTO):    Access ID __________, YubiKey SN __________
Sandra Ballard (COO):           Access ID __________, YubiKey SN __________
Dev #1 (TBD):                   Access ID __________, YubiKey SN __________
```

Plus one shelf-spare per role in case of loss (2 spares total for 3 users).

## Compliance mapping

| Control | How v2 satisfies |
|---|---|
| **IA-2(1)** Network access for privileged accts | WebAuthn / PIV only |
| **IA-2(2)** Network access for non-priv accts | WebAuthn / PIV only |
| **IA-2(6)** Access to privileged functions | FIPS 140-2/3 hardware (YubiKey 5 FIPS / CAC) |
| **IA-2(8)** Replay-resistant auth | FIDO2 challenge-response, Cognito JWT exp ≤15 min |
| **IA-2(11)** Remote access additional factor | Satisfied by WebAuthn being the only mechanism |
| **IA-2(12)** AAL3 for privileged access | FIPS-validated hardware authenticator, verifier-impersonation resistant |
| **IA-5(1)(a)** Password complexity | N/A — no user passwords |
| **IA-5(2)** PKI-based authentication | CAC pathway |
| **IA-5(11)** Hardware token | CAC + YubiKey |
| **IA-6** Authenticator feedback | No password display; WebAuthn is silent |
| **IA-8** Identification/auth of non-org users | SAML federation for CAC-enabled DoD users |
| **AC-7** Unsuccessful login attempts | WebAuthn hardware lockout after N attempts (per key policy) |
| **AC-12** Session termination | 15 min idle, 8 hr absolute |
| **AU-2** Audit events | Provisioning, login, re-enrollment, Access-ID resolution all audited |
| **AU-10** Non-repudiation | Access ID → audit actor_id; private key never leaves hardware |
| **SC-23** Session authenticity | Cognito-signed JWT; see cognitoClient.js |

**NIST SP 800-63-3 target:** **AAL3**
- Multi-factor hardware cryptographic authenticator ✓
- Verifier-impersonation resistance (origin-bound WebAuthn) ✓
- Verifier-compromise resistance (public-key crypto) ✓

## Cognito implementation details

**User pool configuration:**
```
UsernameAttributes: []             # NOT email, NOT phone
UsernameConfiguration:
  CaseSensitive: true              # Access IDs are case-sensitive to prevent typo collisions
Policies:
  PasswordPolicy:
    MinimumLength: 32              # Server-generated only; user never sees
    RequireUppercase: true
    RequireLowercase: true
    RequireNumbers: true
    RequireSymbols: true
AccountRecoverySetting:
  RecoveryMechanisms: []           # No self-service recovery; admin-only
MfaConfiguration: ON
EnabledMfas:
  - SOFTWARE_TOKEN_MFA             # For break-glass only, not for normal use
  - WEBAUTHN                       # Primary — YubiKey + CAC via PIV applet
Schema:
  - Name: preferred_username
    AttributeDataType: String
    Required: true
    Mutable: false                 # Access ID never changes
  - Name: custom:role
    AttributeDataType: String
    Required: true
    Mutable: true                  # Role can change during user lifetime
  - Name: custom:tenant_id
    AttributeDataType: String
    Required: true
    Mutable: false                 # Tenant assignment is immutable per account
  - Name: email
    AttributeDataType: String
    Required: true
    Mutable: false                 # Linked to real human; name-change path = new account
  - Name: name
    AttributeDataType: String
    Required: true
    Mutable: true                  # Legal name can change
```

**App client configuration:**
```
AllowedOAuthFlows: [implicit]      # Not authorization code — SPA
AllowedOAuthScopes: [openid, profile, email]
ExplicitAuthFlows:
  - ALLOW_USER_AUTH                # Enables WebAuthn
  - ALLOW_REFRESH_TOKEN_AUTH
  # NOT: USER_PASSWORD_AUTH, USER_SRP_AUTH, ADMIN_USER_PASSWORD_AUTH
PreventUserExistenceErrors: ENABLED
TokenValidity:
  IdToken: 15 min
  AccessToken: 15 min
  RefreshToken: 8 hr
```

**Why `USER_PASSWORD_AUTH` is DISABLED on the pool:**
Even though passwords exist in the backing store (server-generated),
disabling password auth at the app-client level means any Lambda or
client that tries to authenticate with username+password fails. The
only path in = WebAuthn.

## CAC / PIV integration detail

CAC authentication uses the PIV applet on the YubiKey OR the DoD-issued
CAC card itself. The flow is identical from Cognito's perspective — both
present as WebAuthn / FIDO2 authenticators via the browser's native
PKCS#11 bridge (ActivClient on Windows, CAC middleware on macOS).

For federated DoD users with `.mil` emails:
- Add a SAML Identity Provider in Cognito pointing at the customer's ADFS /
  Okta / Entra instance
- Customer's users authenticate via CAC at their home IdP → SAML assertion
  into Cognito with `preferred_username` claim = the Access ID we provisioned
- No WebAuthn re-enrollment required since the home IdP already enforces AAL3

## Migration path from v1

v1 and v2 coexist behind a Cognito pool selector:

```
VITE_AUTH_V2=1  → use v2 user pool (Access ID + WebAuthn)
VITE_AUTH_V2=0  → use v1 user pool (email + password + TOTP)
```

**Sequence:**
1. **Stage 1 — build v2 pool** alongside existing v1 pool. New user pool ID
   lives in `VITE_COGNITO_POOL_ID_V2` and `VITE_COGNITO_CLIENT_ID_V2`.
2. **Stage 2 — build v2 login flow** in `src/auth/accessId.js` (parallel to
   `src/auth/cognitoClient.js`). React component `AccessIdLogin.jsx` renders
   when `VITE_AUTH_V2=1`.
3. **Stage 3 — admin console provisioning UI** that generates Access IDs
   and sends enrollment tokens.
4. **Stage 4 — dev team migrates to v2.** Fred, Sandra, and the dev team
   provision themselves Access IDs and YubiKeys. Keep using v1 for backward
   test until it's proven.
5. **Stage 5 — first customer POC on v2 only.** v1 remains disabled for
   any new customer.
6. **Stage 6 — delete v1 pool** once no account has logged into it for 30
   days. Audit any accounts still active and migrate before deletion.

**Rollback plan:** If v2 breaks, set `VITE_AUTH_V2=0` in the frontend
.env, redeploy frontend. v1 pool still exists until Stage 6. Cognito
pool deletion is reversible for 30 days after the delete command.

## Open decisions (require Fred's input)

1. ✅ **CLOSED 2026-12-12 — Both CAC and YubiKey accepted (either factor
   authenticates).** AND-both-required reserved for hypothetical TS/SCI
   customer tier. YubiKey distribution via BIS3 direct shipment; CAC
   obtained by users through DoD channels. See "Supply chain / serial
   tracking" section below.

2. **Access ID format: role-prefix+base32 vs three-word?**
   - **Recommended: role-prefix+base32** (`agent-7Z3K9F-NMQ`)
   - Three-word (`brave-copper-swallow`) if usability testing reveals
     federal users bounce off alphanumeric

3. **Session timeout: 15 min / 8 hr acceptable?**
   - Per FedRAMP High AC-12 requires reauth after inactivity but doesn't
     specify a cap
   - 15 min is aggressive; 30 min is more common. Check with Fred's own
     preference for his dev team ergonomics vs customer expectations

4. **Multiple Access IDs per human?**
   - **Recommended: YES** — a user who is both an ISSM and a SysAdmin gets
     two separate Access IDs, each scoped to its role. Prevents role
     ambiguity and keeps credentials narrowly scoped

5. **Service / machine identities (`svc-` prefix)?**
   - **Recommended: YES, but with different credential model** — service
     accounts authenticate via mTLS client certs or short-lived STS tokens,
     not WebAuthn (no human to tap a key)

6. **Where does the Access ID appear in audit logs?**
   - **Recommended: Access ID in `actor_id` column** (replaces current email
     or `sub`). Name resolution available only via admin console action
     which itself emits AU-2.

7. **Enrollment token format?**
   - Options: single-use JWT with 24-hour expiry, 6-digit numeric code
     sent via encrypted email, QR code on a physical card
   - **Recommended: single-use JWT via signed email (S/MIME)** for dev;
     physical QR card for production federal customers

## Non-decisions (closed)

- **No SMS MFA** — FedRAMP High forbids it per IA-2(11); NIST SP 800-63-3 downgraded it to AAL1 in 2017
- **No email OTP** — email is not an AAL3 factor
- **No password-only fallback** — ever. Service accounts have different model entirely
- **TOTP is break-glass only** — enabled for admin recovery scenarios, never as primary auth for normal users

## Files that will change in implementation (estimate)

| File | Change |
|---|---|
| `src/auth/accessId.js` (new) | WebAuthn registration + authentication helpers |
| `src/components/AccessIdLogin.jsx` (new) | v2 login UI |
| `src/components/AccessIdEnroll.jsx` (new) | First-login enrollment |
| `src/components/AdminConsole.jsx` | Access ID provisioning UI |
| `src/components/Auth.jsx` | v1/v2 selector; v1 preserved for rollback |
| `backend-lambdas/auth-provision/` (new) | Admin provision Lambda |
| `backend-lambdas/auth-resolve/` (new) | Access ID → user lookup (audited) |
| `backend-lambdas/_shared/jwt_verifier.py` | No change — JWT verification works same |
| `infra/cognito-v2.tf` (new) | Terraform for the v2 pool |
| `docs/hosting-policy.md` | Add Access ID = PII line |
| `backend-lambdas/_shared/migrations/004_access_id_audit.sql` (new) | Audit table column rename `email` → `access_id` or leave both |

Estimate: **2 weeks for parallel v2 build, 1 week internal testing, then roll v2-only for first customer POC**

## Related documents

- `docs/audits/SECURITY-AUDIT-20261212.md` — tonight's audit
- `docs/hosting-policy.md` — commercial-cloud exclusion
- `docs/demo-mode.md` — segregated demo build posture
- `backend-lambdas/_shared/secrets-setup.md` — AU-9 role allowlist deployment

## Changelog

- **2026-12-12 (01)** — Initial draft. Approved for prototyping once C-4 + C-5 audit fixes land.
- **2026-12-12 (02)** — CLOSED: both CAC and YubiKey acceptable (not AND).
  BIS3 ships YubiKey direct with per-unit serial tracking; CAC obtained
  by users via DoD channels. Added "Supply chain / serial tracking" section
  mapping to NIST SP 800-161 SA-12 / CM-8 / MP-5 / PE-16 / AU-10.
