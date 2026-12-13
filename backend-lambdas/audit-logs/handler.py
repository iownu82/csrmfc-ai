"""
BIS3 Defense - audit-logs Lambda

Handles audit log ingestion (POST /audit) and query (GET /audit).
This is the first endpoint in the GovCloud migration path — proves the
Cognito → API Gateway → Lambda → RDS pipeline before poam and sprs
follow the same pattern.

Routes:
    POST /audit          Append an audit event (from frontend auditLogger)
    GET  /audit          Query recent events, filtered by actor/action/target

Authentication:
    All routes require a valid Cognito access token (Bearer or httpOnly cookie).
    The verified JWT's sub claim is cross-checked against the body's actor_id
    on POST — users can't log events under someone else's identity. GET is
    scoped to the caller's tenant_id (custom:tenant_id claim).

Federal compliance:
    AU-2    Audit Events - what gets logged (any state-changing action)
    AU-3    Content of Audit Records - timestamp, actor, action, target, details, IP
    AU-9    Protection of Audit Information - append-only (no UPDATE/DELETE path)
    AU-10   Non-repudiation - actor_id bound to verified JWT sub
    AC-3    Access Enforcement - JWT required; tenant isolation on queries
    IA-2    Identification and Authentication - JWT verification
"""

import json
import re
import logging
import sys
from datetime import datetime, timezone

sys.path.insert(0, "/var/task")

from cookies import extract_auth_token
# L-2: shared verify_caller + require_tenant
from auth_helpers import verify_caller, require_tenant
from jwt_verifier import (
    verify_access_token,
    verify_id_token,
    extract_user_info,
    JWTVerificationError,
)
from responses import success, unauthorized, bad_request, forbidden, internal_error
import db
from db import DBError
import hash_chain


logger = logging.getLogger()
logger.setLevel(logging.INFO)


# ── Validation constants ───────────────────────────────────────────────────
# Keep these aligned with the frontend auditLogger.js shape.
MAX_ACTION_LEN     = 128
MAX_TARGET_TYPE_LEN = 64
MAX_DETAILS_BYTES  = 32 * 1024   # 32KB JSON limit — protects DB from huge payloads
MAX_QUERY_LIMIT     = 500
# M-1: length caps on user-controlled audit fields. Prevents a client
# from stuffing megabytes into session_id/nonce/UA/IP (DoS vector on
# the audit_log row size + log-injection via long UA strings).
MAX_SESSION_ID_LEN  = 64    # UUID is 36; 64 tolerates a scheme prefix.
MAX_NONCE_LEN       = 128   # 32 bytes b64url = 43; 128 is comfortable.
MAX_IP_ADDRESS_LEN  = 45    # IPv6 with brackets + zone id = 45.
MAX_USER_AGENT_LEN  = 500   # Real-world UAs are <=~300.
# M-8: details JSONB nesting cap. A deeply-nested JSON object
# ({"a":{"a":{"a":... 1000 levels}}}) can pass the byte-length cap
# while triggering Postgres JSONB parser recursion issues, downstream
# query bloat, and audit-review UI pain. 10 levels is comfortably over
# any legitimate structured-audit-event shape we've seen.
MAX_DETAILS_DEPTH = 10

# M-9 AC-3: only these roles can read ALL audit events within their
# tenant. Everyone else is restricted to their OWN events.
# Keeps unprivileged users from doing sidelong surveillance of their
# own org's activity (e.g. junior analyst watching when the ISSM is
# or isn't logged in). Mirrors the DoD AU-7 'only authorized reviewers'
# requirement.
PRIVILEGED_AUDIT_ROLES = frozenset({"issm", "isso", "admin", "sca"})




def _get_client_ip(event: dict) -> str:
    """Extract client IP from API Gateway proxy event."""
    try:
        return event.get("requestContext", {}).get("identity", {}).get("sourceIp", "")
    except Exception:
        return ""


def _get_user_agent(event: dict) -> str:
    """Extract user-agent header from API Gateway proxy event."""
    headers = event.get("headers") or {}
    return headers.get("User-Agent") or headers.get("user-agent") or ""


def _json_depth(obj, _remaining: int = MAX_DETAILS_DEPTH) -> int:
    """
    Compute the maximum nesting depth of a JSON-decoded object.

    Semantics (tested below):
        scalar                      → 0
        {} / []                     → 1
        {"a": 1}                    → 1
        {"a": {"b": 1}}             → 2
        {"a": [1,2,{"b":1}]}        → 3

    Short-circuits as soon as `_remaining` goes negative — a deeply
    malicious input is detected after MAX_DETAILS_DEPTH+1 levels of
    recursion, not all of them.
    """
    if _remaining < 0:
        # Signal "over the cap" with a value that will definitely
        # exceed MAX_DETAILS_DEPTH when the caller compares.
        return MAX_DETAILS_DEPTH + 1
    if isinstance(obj, dict):
        if not obj:
            return 1
        return 1 + max(_json_depth(v, _remaining - 1) for v in obj.values())
    if isinstance(obj, list):
        if not obj:
            return 1
        return 1 + max(_json_depth(v, _remaining - 1) for v in obj)
    return 0


def handle_post(event: dict, user_info: dict) -> dict:
    """
    POST /audit — append an audit log entry.

    Body (JSON):
        {
            "action": "poam.create",          required, ≤128 chars
            "target_id": "uuid",              optional
            "target_type": "poam",            optional, ≤64 chars
            "details": {...},                 optional, ≤32KB when JSON-encoded
            "session_id": "...",              optional
            "nonce": "...",                   optional
            "request_ts": "2026-12-12T20:00:00Z"   optional, else now()
        }

    The caller's identity (actor_id, actor_role, org_id) comes from the
    verified JWT — the body CANNOT override it (AU-10 non-repudiation).
    """
    try:
        body_raw = event.get("body") or "{}"
        body = json.loads(body_raw) if isinstance(body_raw, str) else body_raw
    except json.JSONDecodeError:
        return bad_request("Invalid JSON body", event=event)

    if not isinstance(body, dict):
        return bad_request("Body must be a JSON object", event=event)

    action = body.get("action")
    if not action or not isinstance(action, str) or len(action) > MAX_ACTION_LEN:
        return bad_request("Field 'action' required, ≤128 chars", "INVALID_ACTION", event=event)

    target_id   = body.get("target_id") or None
    target_type = body.get("target_type") or None
    if target_type and (not isinstance(target_type, str) or len(target_type) > MAX_TARGET_TYPE_LEN):
        return bad_request("'target_type' must be string ≤64 chars", "INVALID_TARGET_TYPE", event=event)

    details = body.get("details")
    if details is not None:
        # M-8: depth check BEFORE json.dumps. Prevents a malicious client
        # from CPU-bombing the dumps call on a billion-level-nested input
        # (the json module handles depth but we want to reject early).
        if _json_depth(details) > MAX_DETAILS_DEPTH:
            return bad_request(
                f"'details' exceeds {MAX_DETAILS_DEPTH}-level nesting cap",
                "INVALID_DETAILS_DEPTH",
                event=event,
            )
        try:
            details_json = json.dumps(details)
        except (TypeError, ValueError):
            return bad_request("'details' must be JSON-serializable", "INVALID_DETAILS", event=event)
        if len(details_json.encode("utf-8")) > MAX_DETAILS_BYTES:
            return bad_request("'details' exceeds 32KB", "DETAILS_TOO_LARGE", event=event)
    else:
        details_json = "{}"

    session_id  = body.get("session_id") or None
    if session_id is not None and (not isinstance(session_id, str) or len(session_id) > MAX_SESSION_ID_LEN):
        return bad_request("'session_id' must be string ≤64 chars",
                           "INVALID_SESSION_ID", event=event)
    nonce       = body.get("nonce") or None
    if nonce is not None and (not isinstance(nonce, str) or len(nonce) > MAX_NONCE_LEN):
        return bad_request("'nonce' must be string ≤128 chars",
                           "INVALID_NONCE", event=event)

    # Parse request_ts if provided; else use server clock (authoritative)
    request_ts_str = body.get("request_ts")
    if request_ts_str:
        try:
            # Accept ISO 8601; fromisoformat handles both with and without 'Z'
            request_ts = datetime.fromisoformat(request_ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            return bad_request("'request_ts' must be ISO 8601", "INVALID_TIMESTAMP", event=event)
    else:
        request_ts = datetime.now(timezone.utc)

    # Identity from VERIFIED JWT — never from body
    actor_id   = user_info.get("user_id")
    actor_role = user_info.get("role") or "unknown"
    org_id     = user_info.get("tenant_id") or None

    ip         = _get_client_ip(event)
    user_agent = _get_user_agent(event)
    # M-1: defensive caps on header-derived fields. Oversized values are
    # truncated (not rejected — the audit row still writes with the
    # structural truth we have). Log-injection payloads in UA strings get
    # snipped to a safe size for CloudWatch.
    if ip and len(ip) > MAX_IP_ADDRESS_LEN:
        ip = ip[:MAX_IP_ADDRESS_LEN]
    if user_agent and len(user_agent) > MAX_USER_AGENT_LEN:
        user_agent = user_agent[:MAX_USER_AGENT_LEN]

    # ── Hash chain (AU-9) ──────────────────────────────────────────────
    # Build the entry dict in the canonical form expected by hash_chain.
    # `details` is parsed back from the JSON string so the chain hashes the
    # structured content (not the string encoding) — the Python JSON
    # round-trip loses nothing because details were JSON-safe on input.
    entry = {
        "org_id":      str(org_id) if org_id else None,
        "actor_id":    str(actor_id) if actor_id else None,
        "actor_role":  actor_role,
        "action":      action,
        "target_id":   str(target_id) if target_id else None,
        "target_type": target_type,
        "ip_address":  ip or None,
        "user_agent":  user_agent or None,
        "session_id":  session_id,
        "nonce":       nonce,
        "request_ts":  request_ts,   # timezone-aware datetime
        "details":     json.loads(details_json) if details_json else {},
    }

    def _write_with_chain(conn):
        """
        One transaction:
          1. pg_advisory_xact_lock serializes same-org writers
          2. SELECT last row's entry_hash for this org (or genesis if none)
          3. Compute SHA-256 of previous_hash || canonical_entry_json
          4. INSERT with previous_hash + entry_hash set
        The lock scope is the transaction, so commit releases it.
        """
        with conn.cursor() as cur:
            # Lock per-tenant chain. hashtext() reduces the UUID string to a
            # 32-bit int fitting pg_advisory_xact_lock's single-arg signature.
            # Two writers for the same org serialize; two writers for
            # different orgs do not block each other.
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (str(org_id),))

            # Read the chain's current tail. Only rows that already have
            # entry_hash participate (the partial index idx_audit_log_org_hashed_id
            # makes this O(log n)).
            cur.execute(
                """SELECT entry_hash FROM audit_log
                     WHERE org_id = %s AND entry_hash IS NOT NULL
                     ORDER BY id DESC LIMIT 1""",
                (org_id,),
            )
            tail = cur.fetchone()
            previous_hash = tail["entry_hash"] if tail else hash_chain.genesis_hash(str(org_id))

            # Compute the new row's hash BEFORE the INSERT so the chain
            # binds to the exact bytes that get stored.
            entry_hash = hash_chain.compute_row_hash(previous_hash, entry)

            cur.execute(
                """
                INSERT INTO audit_log
                    (org_id, actor_id, actor_role, action, target_id, target_type,
                     ip_address, user_agent, session_id, nonce, request_ts, details,
                     previous_hash, entry_hash)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                RETURNING id, created_at, entry_hash
                """,
                (org_id, actor_id, actor_role, action, target_id, target_type,
                 ip, user_agent, session_id, nonce, request_ts, details_json,
                 previous_hash, entry_hash),
            )
            return dict(cur.fetchone())

    try:
        row = db.execute_transaction(_write_with_chain)
        return success(
            {
                "id":         row["id"],
                "created_at": row["created_at"],
                "entry_hash": row["entry_hash"],   # Client gets the hash for independent verification
            },
            status_code=201,
            event=event,
        )
    except DBError:
        return internal_error("Audit write failed", event=event)


def handle_get(event: dict, user_info: dict) -> dict:
    """
    GET /audit — query recent audit events, scoped to caller's org.

    Query string params:
        limit=100              default 100, max 500
        actor_id=<uuid>        optional filter
        action=<string>        optional exact-match filter
        target_type=<string>   optional filter
        since=<iso timestamp>  optional — events at or after this time
    """
    org_id = user_info.get("tenant_id")
    if not org_id:
        # No tenant means no data — never fall through to "all orgs"
        return unauthorized("No tenant context", event=event)

    qs = event.get("queryStringParameters") or {}

    try:
        limit = int(qs.get("limit", "100"))
    except (ValueError, TypeError):
        return bad_request("'limit' must be integer", event=event)
    limit = max(1, min(limit, MAX_QUERY_LIMIT))

    conditions = ["org_id = %s"]
    params: list = [org_id]

    # M-9: horizontal priv escalation guard. Unprivileged users can only
    # read their OWN events, regardless of any actor_id query param they
    # pass. A privileged user (ISSM/ISSO/admin/SCA) can filter by actor_id
    # to review another user's activity.
    caller_role = (user_info.get("role") or "").lower()
    caller_id = user_info.get("user_id")
    is_privileged = caller_role in PRIVILEGED_AUDIT_ROLES

    if not is_privileged:
        if not caller_id:
            # No user_id on the token → can't scope — refuse.
            return forbidden("Audit review requires an identified user",
                             event=event)
        conditions.append("actor_id = %s")
        params.append(caller_id)
    elif qs.get("actor_id"):
        # Privileged + explicit actor_id filter honored.
        conditions.append("actor_id = %s")
        params.append(qs["actor_id"])

    if qs.get("action"):
        if len(qs["action"]) > MAX_ACTION_LEN:
            return bad_request("'action' too long", event=event)
        conditions.append("action = %s")
        params.append(qs["action"])

    if qs.get("target_type"):
        if len(qs["target_type"]) > MAX_TARGET_TYPE_LEN:
            return bad_request("'target_type' too long", event=event)
        conditions.append("target_type = %s")
        params.append(qs["target_type"])

    if qs.get("since"):
        try:
            since_ts = datetime.fromisoformat(qs["since"].replace("Z", "+00:00"))
        except (ValueError, TypeError):
            return bad_request("'since' must be ISO 8601", event=event)
        conditions.append("created_at >= %s")
        params.append(since_ts)

    # L-6: cursor pagination via after_id. Client reads events in batches,
    # passing the last-seen id back as after_id to get the next page.
    # Because the query is ORDER BY created_at DESC and id is monotonic,
    # the filter `id < after_id` gives the strictly-older events. Avoids
    # OFFSET (expensive on long tables) and avoids the same-timestamp
    # skip-page bug that time-based cursors have.
    after_id = qs.get("after_id")
    if after_id:
        if not re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", after_id, re.IGNORECASE):
            return bad_request("'after_id' must be a UUID", event=event)
        conditions.append("id < %s")
        params.append(after_id)

    sql = f"""
        SELECT id, org_id, actor_id, actor_role, action,
               target_id, target_type, ip_address, user_agent,
               session_id, request_ts, details, created_at,
               previous_hash, entry_hash
        FROM audit_log
        WHERE {' AND '.join(conditions)}
        ORDER BY created_at DESC
        LIMIT %s
    """
    params.append(limit)

    try:
        rows = db.fetch_all(sql, tuple(params))
        return success({"events": rows, "count": len(rows)}, event=event)
    except DBError:
        return internal_error("Audit query failed", event=event)


def lambda_handler(event: dict, context) -> dict:
    # CORS preflight — no auth needed
    method = (event.get("httpMethod") or "").upper()
    if method == "OPTIONS":
        return success({}, status_code=204, event=event)

    # Verify caller
    try:
        user_info = verify_caller(event)
    except JWTVerificationError as e:
        logger.info("audit-logs auth failed: %s", str(e))
        return unauthorized("Session expired or invalid", event=event)

    if method == "POST":
        return handle_post(event, user_info)
    if method == "GET":
        return handle_get(event, user_info)

    return bad_request(f"Method {method} not supported", "METHOD_NOT_ALLOWED", event=event)
