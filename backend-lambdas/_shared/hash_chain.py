"""
BIS3 Defense — Audit Log SHA-256 Hash Chain Helpers

Implements the tamper-evident chain documented in src/security/auditLogger.js
and schema column audit_log.previous_hash. Previously documented but never
implemented (CRITICAL finding C-4 in 2026-12-12 audit).

Chain format:
    row_hash(n)        = SHA256(previous_hash(n) || canonical_json(entry(n)))
    previous_hash(0)   = SHA256("csrmfc-audit-genesis:" || str(org_id))
    previous_hash(n+1) = row_hash(n)

Where canonical_json(entry) is produced by `canonical_entry_json()` below —
a deterministic UTF-8 encoding that any language implementation will produce
the same bytes from. Keys are sorted; no whitespace. Field order:
    org_id, actor_id, actor_role, action, target_id, target_type,
    ip_address, user_agent, session_id, nonce, request_ts, details

created_at is NOT in the hash. It's observational — the authoritative time
is request_ts, which the client sends (or the handler sets at receipt).
Including created_at would mean the hash can't be computed before INSERT
because the DB sets DEFAULT now(). Excluding it lets the app compute the
hash deterministically and the chain binds to event time, not storage time.

Concurrency: the audit-logs handler must hold pg_advisory_xact_lock on
hashtext(org_id::text) between SELECT last_hash and INSERT. Without the
lock, two writers can race and produce a forked chain.

Verification: audit_log_verify_chain() in migration 004 walks the chain
for an org_id range and returns boolean. For a 3PAO assessor, this is
the "show me AU-9 integrity is intact" button.

Federal controls:
    AU-9     Protection of Audit Information - chain detects tampering
    AU-9(3)  Cryptographic Protection - SHA-256 hash function
    AU-10    Non-repudiation - cannot alter an actor's past actions without
             invalidating all subsequent chain entries
    AU-11    Audit Record Retention - verification doesn't require decrypting
             archived data, just hash recomputation
    SC-13    Cryptographic Protection - SHA-256 is FIPS 140-2/3 approved
"""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Optional


GENESIS_PREFIX = "csrmfc-audit-genesis:"


def canonical_entry_json(entry: dict[str, Any]) -> bytes:
    """
    Produce the deterministic byte string that gets hashed for a given audit
    entry. Any Python version + any other language implementation (future JS,
    Go, Rust verifiers) that follows RFC 8259 JSON + sort_keys + no whitespace
    produces identical bytes.

    Only the fields listed in HASHED_FIELDS are included. Missing fields are
    serialized as JSON null. Extra fields are ignored — this is a feature:
    schema evolution can add fields without breaking existing chains, as long
    as the HASHED_FIELDS list is the same vintage as the rows being verified.

    Note on `request_ts`: must be an ISO 8601 UTC string "YYYY-MM-DDTHH:MM:SS.ffffff+00:00"
    to be deterministic. A datetime object gets stringified here. A naive
    datetime without tzinfo is a bug and rejected.
    """
    normalized = {}
    for k in HASHED_FIELDS:
        v = entry.get(k)
        if isinstance(v, datetime):
            if v.tzinfo is None:
                raise ValueError(f"hash_chain: field {k!r} has naive datetime; must be timezone-aware")
            normalized[k] = v.astimezone(timezone.utc).isoformat()
        else:
            normalized[k] = v

    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


# Canonical field order in the hash. Changes to this list invalidate all
# existing chains, so freeze it and only append on major version bumps.
HASHED_FIELDS = (
    "org_id",
    "actor_id",
    "actor_role",
    "action",
    "target_id",
    "target_type",
    "ip_address",
    "user_agent",
    "session_id",
    "nonce",
    "request_ts",
    "details",
)


def genesis_hash(org_id: str) -> str:
    """
    The seed hash for a new tenant's first audit row. SHA-256 of
    "csrmfc-audit-genesis:" || str(org_id). Deterministic given the org_id.
    """
    if not org_id:
        raise ValueError("genesis_hash: org_id required")
    h = hashlib.sha256()
    h.update(GENESIS_PREFIX.encode("utf-8"))
    h.update(str(org_id).encode("utf-8"))
    return h.hexdigest()


def compute_row_hash(previous_hash: str, entry: dict[str, Any]) -> str:
    """
    Produce the row_hash for an entry given the chain's previous hash.

    row_hash(n) = SHA256( previous_hash(n) || canonical_json(entry(n)) )

    previous_hash is the hex-encoded SHA-256 of the previous row (or the
    genesis hash for the first row). Concatenation uses a `||` byte separator
    so no two neighboring inputs can be ambiguous.
    """
    if not previous_hash:
        raise ValueError("compute_row_hash: previous_hash required")
    if len(previous_hash) != 64:
        raise ValueError(f"compute_row_hash: previous_hash must be 64 hex chars, got {len(previous_hash)}")
    try:
        int(previous_hash, 16)
    except ValueError:
        raise ValueError("compute_row_hash: previous_hash must be hex")

    h = hashlib.sha256()
    h.update(previous_hash.encode("ascii"))
    h.update(b"||")
    h.update(canonical_entry_json(entry))
    return h.hexdigest()


def verify_row(previous_hash: str, entry: dict[str, Any], claimed_hash: str) -> bool:
    """
    Independently recompute a row's hash from its previous_hash + canonical
    fields and compare to the claimed row_hash. Used by audit integrity
    verifiers. Constant-time comparison to defeat side-channel timing attacks.
    """
    expected = compute_row_hash(previous_hash, entry)
    # Constant-time comparison - both strings are 64 chars so this doesn't
    # leak length, but we use hmac.compare_digest for value-equality.
    import hmac
    return hmac.compare_digest(expected, claimed_hash)
