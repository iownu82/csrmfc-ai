"""
BIS3 Defense - poam Lambda

CRUD for the POAM (Plan of Action & Milestones) table. Backs the frontend
POAMTracker component and the Nessus importer.

Routes:
    GET    /poam           List POAMs for caller's org (filterable by status, cat, cve, stig_id)
    POST   /poam           Create a POAM (server assigns id + poam_number)
    GET    /poam/{id}      Fetch a single POAM
    PATCH  /poam/{id}      Update mutable fields (never org_id, never poam_number)
    DELETE /poam/{id}      Soft-delete — sets status='deferred' (never hard-deletes)

Authentication:
    All routes require a valid Cognito access/id token.
    created_by / updated_by come from the verified JWT sub.
    org_id comes from the JWT's custom:tenant_id claim — body cannot override.
    All queries scoped to caller's org.

Federal compliance:
    CA-5  POA&M - this IS the POA&M management surface
    AU-10 Non-repudiation - created_by/updated_by bound to JWT
    AC-3  Access Enforcement - JWT required; org isolation on every query
    SI-2  Flaw Remediation - status + scheduled_date lifecycle
"""

import json
import logging
import re
import sys
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation

sys.path.insert(0, "/var/task")

from cookies import extract_auth_token
from jwt_verifier import (
    verify_access_token,
    verify_id_token,
    extract_user_info,
    JWTVerificationError,
)
from responses import success, unauthorized, bad_request, internal_error, forbidden, error as err_response
import db
from db import DBError


logger = logging.getLogger()
logger.setLevel(logging.INFO)


# ── Validation constants ───────────────────────────────────────────────────
VALID_CAT    = {"CAT I", "CAT II", "CAT III"}
VALID_STATUS = {"ongoing", "completed", "risk-accepted", "deferred"}
VALID_RISK   = {"low", "moderate", "high", "very-high"}

MAX_TEXT_LEN       = 2000     # Matches frontend sanitize cap
MAX_SHORT_LEN      = 256
MAX_QUERY_LIMIT    = 500

# UUID v4-ish shape — permissive (accepts any version)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def _verify_caller(event: dict) -> dict:
    id_token, access_token = extract_auth_token(event)
    if not id_token and not access_token:
        raise JWTVerificationError("No token")
    claims = verify_id_token(id_token) if id_token else verify_access_token(access_token)
    return extract_user_info(claims)


def _require_tenant(user_info: dict) -> str:
    """Return the tenant_id (org_id) or raise an error that maps to unauthorized."""
    tid = user_info.get("tenant_id")
    if not tid:
        raise JWTVerificationError("No tenant context")
    return tid


def _get_path_id(event: dict) -> str | None:
    """Pull {id} out of the path. Supports both proxy+ and REST API path params."""
    params = event.get("pathParameters") or {}
    raw = params.get("id") or params.get("proxy")
    if not raw:
        return None
    # Strip anything after a trailing slash
    raw = raw.split("/")[0]
    return raw if UUID_RE.match(raw) else None


def _sanitize_text(v, max_len: int = MAX_TEXT_LEN) -> str | None:
    """
    Validate + length-clamp a text field. Returns None for None/empty.

    M-3 (2026-12-13): HTML escaping was REMOVED from this function. The
    prior behavior corrupted legitimate text containing <, >, or " — a
    POAM weakness containing "SELECT * FROM t WHERE x > 5" would round-trip
    through the DB as "...WHERE x &gt; 5" and render that way in the UI.
    XSS prevention is the RENDERER's job (React JSX auto-escapes every
    interpolation; our frontend never uses dangerouslySetInnerHTML on POAM
    text fields). Storing escaped content lies about what the user typed.

    Length + type checks remain here; escaping moved to the display layer.
    """
    if v is None:
        return None
    if not isinstance(v, str):
        v = str(v)
    v = v.strip()
    if not v:
        return None
    return v[:max_len]


def _parse_date(v) -> date | None:
    if v is None or v == "":
        return None
    if isinstance(v, date) and not isinstance(v, datetime):
        return v
    try:
        # Accept YYYY-MM-DD or full ISO 8601
        s = str(v).strip()
        if "T" in s:
            return datetime.fromisoformat(s.replace("Z", "+00:00")).date()
        return date.fromisoformat(s)
    except (ValueError, TypeError):
        return None


def _parse_cvss(v) -> Decimal | None:
    if v is None or v == "":
        return None
    try:
        n = Decimal(str(v))
        if n < 0 or n > 10:
            return None
        # Clamp to one decimal place to match NUMERIC(3,1)
        return n.quantize(Decimal("0.1"))
    except (InvalidOperation, ValueError, TypeError):
        return None


def _row_to_dict(row: dict) -> dict:
    """Serialize a row for JSON, matching frontend field names (camelCase for id-ish, snake_case for data)."""
    # Keep the frontend's existing field names from poamService.js
    return {
        "id":            str(row["id"]),
        "poamNumber":    row["poam_number"],
        "orgId":         str(row["org_id"]) if row.get("org_id") else None,
        "createdBy":     str(row["created_by"]) if row.get("created_by") else None,
        "updatedBy":     str(row["updated_by"]) if row.get("updated_by") else None,
        "weakness":      row.get("weakness"),
        "source":        row.get("source"),
        "cat":           row.get("cat"),
        "rawSeverity":   row.get("raw_severity"),
        "cvss":          float(row["cvss"]) if row.get("cvss") is not None else None,
        "cve":           row.get("cve"),
        "stigId":        row.get("stig_id"),
        "control":       row.get("control"),
        "poc":           row.get("poc"),
        "resources":     row.get("resources"),
        "scheduledDate": row["scheduled_date"].isoformat() if row.get("scheduled_date") else None,
        "description":   row.get("description"),
        "comments":      row.get("comments"),
        "milestones":    row.get("milestones") or [],
        "status":        row.get("status"),
        "residualRisk":  row.get("residual_risk"),
        "completedAt":   row["completed_at"].isoformat() if row.get("completed_at") else None,
        "createdAt":     row["created_at"].isoformat() if row.get("created_at") else None,
        "updatedAt":     row["updated_at"].isoformat() if row.get("updated_at") else None,
    }


# ── Handlers ───────────────────────────────────────────────────────────────

def handle_list(event: dict, user_info: dict) -> dict:
    """GET /poam — list POAMs for caller's org."""
    org_id = _require_tenant(user_info)
    qs = event.get("queryStringParameters") or {}

    conditions = ["org_id = %s"]
    params: list = [org_id]

    if qs.get("status"):
        if qs["status"] not in VALID_STATUS:
            return bad_request(f"'status' must be one of {sorted(VALID_STATUS)}", event=event)
        conditions.append("status = %s")
        params.append(qs["status"])

    if qs.get("cat"):
        if qs["cat"] not in VALID_CAT:
            return bad_request(f"'cat' must be one of {sorted(VALID_CAT)}", event=event)
        conditions.append("cat = %s")
        params.append(qs["cat"])

    if qs.get("cve"):
        conditions.append("cve = %s")
        params.append(qs["cve"][:MAX_SHORT_LEN])

    if qs.get("stig_id"):
        conditions.append("stig_id = %s")
        params.append(qs["stig_id"][:MAX_SHORT_LEN])

    try:
        limit = int(qs.get("limit", "500"))
    except (ValueError, TypeError):
        return bad_request("'limit' must be integer", event=event)
    limit = max(1, min(limit, MAX_QUERY_LIMIT))

    sql = f"""
        SELECT id, poam_number, org_id, created_by, updated_by,
               weakness, source, cat, raw_severity, cvss, cve, stig_id,
               control, poc, resources, scheduled_date, description,
               comments, milestones, status, residual_risk, completed_at,
               created_at, updated_at
        FROM poam
        WHERE {' AND '.join(conditions)}
        ORDER BY scheduled_date ASC NULLS LAST, created_at DESC
        LIMIT %s
    """
    params.append(limit)

    try:
        rows = db.fetch_all(sql, tuple(params))
        # Frontend expects a bare array for GET /poam
        return success([_row_to_dict(r) for r in rows], event=event)
    except DBError:
        return internal_error("POAM query failed", event=event)


def handle_get_one(event: dict, user_info: dict, poam_id: str) -> dict:
    """GET /poam/{id}"""
    org_id = _require_tenant(user_info)
    try:
        row = db.fetch_one(
            """SELECT * FROM poam WHERE id = %s AND org_id = %s""",
            (poam_id, org_id),
        )
        if not row:
            return err_response("POAM not found", status_code=404, error_code="NOT_FOUND", event=event)
        return success(_row_to_dict(row), event=event)
    except DBError:
        return internal_error("POAM fetch failed", event=event)


def handle_create(event: dict, user_info: dict) -> dict:
    """POST /poam — create a new POAM. Server assigns id + poam_number."""
    org_id   = _require_tenant(user_info)
    actor_id = user_info.get("user_id")

    try:
        body_raw = event.get("body") or "{}"
        body = json.loads(body_raw) if isinstance(body_raw, str) else body_raw
    except json.JSONDecodeError:
        return bad_request("Invalid JSON body", event=event)

    if not isinstance(body, dict):
        return bad_request("Body must be a JSON object", event=event)

    # Required fields
    weakness = _sanitize_text(body.get("weakness"))
    source   = _sanitize_text(body.get("source"))
    cat      = body.get("cat")
    poc      = _sanitize_text(body.get("poc"))
    sched    = _parse_date(body.get("scheduledDate"))

    if not weakness:
        return bad_request("'weakness' is required", "MISSING_WEAKNESS", event=event)
    if not source:
        return bad_request("'source' is required", "MISSING_SOURCE", event=event)
    if cat not in VALID_CAT:
        return bad_request(f"'cat' must be one of {sorted(VALID_CAT)}", "INVALID_CAT", event=event)
    if not poc:
        return bad_request("'poc' is required", "MISSING_POC", event=event)
    if not sched:
        return bad_request("'scheduledDate' must be a valid date", "INVALID_SCHEDULED_DATE", event=event)

    # Optional fields
    raw_severity = _sanitize_text(body.get("rawSeverity"), MAX_SHORT_LEN)
    cvss         = _parse_cvss(body.get("cvss"))
    cve          = _sanitize_text(body.get("cve"), MAX_SHORT_LEN)
    stig_id      = _sanitize_text(body.get("stigId"), MAX_SHORT_LEN)
    control      = _sanitize_text(body.get("control"))
    resources    = _sanitize_text(body.get("resources"))
    description  = _sanitize_text(body.get("description"))
    comments     = _sanitize_text(body.get("comments"))

    milestones_raw = body.get("milestones")
    if milestones_raw is None:
        milestones_json = "[]"
    else:
        try:
            if not isinstance(milestones_raw, list):
                return bad_request("'milestones' must be an array", "INVALID_MILESTONES", event=event)
            milestones_json = json.dumps(milestones_raw)
            if len(milestones_json.encode("utf-8")) > 32 * 1024:
                return bad_request("'milestones' exceeds 32KB", "MILESTONES_TOO_LARGE", event=event)
        except (TypeError, ValueError):
            return bad_request("'milestones' must be JSON-serializable", "INVALID_MILESTONES", event=event)

    status = body.get("status") or "ongoing"
    if status not in VALID_STATUS:
        return bad_request(f"'status' must be one of {sorted(VALID_STATUS)}", event=event)

    residual_risk = body.get("residualRisk")
    if residual_risk is not None and residual_risk not in VALID_RISK:
        return bad_request(f"'residualRisk' must be one of {sorted(VALID_RISK)}", event=event)

    try:
        # Atomically allocate the next human-readable POAM number
        num_row = db.fetch_one("SELECT next_poam_number(%s) AS n", (org_id,))
        if not num_row or not num_row.get("n"):
            return internal_error("POAM number allocation failed", event=event)
        poam_number = num_row["n"]

        row = db.insert_returning(
            """
            INSERT INTO poam
                (poam_number, org_id, created_by, updated_by, weakness, source, cat,
                 raw_severity, cvss, cve, stig_id, control, poc, resources,
                 scheduled_date, description, comments, milestones, status, residual_risk)
            VALUES (%s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s::jsonb, %s, %s)
            RETURNING *
            """,
            (poam_number, org_id, actor_id, actor_id, weakness, source, cat,
             raw_severity, cvss, cve, stig_id, control, poc, resources,
             sched, description, comments, milestones_json, status, residual_risk),
        )
        return success(_row_to_dict(row), status_code=201, event=event)
    except DBError:
        return internal_error("POAM create failed", event=event)


# Fields the client is allowed to PATCH. org_id, poam_number, created_by,
# created_at are deliberately absent — they're immutable after create.
PATCHABLE = {
    "weakness":      ("weakness",      _sanitize_text),
    "source":        ("source",        _sanitize_text),
    "cat":           ("cat",           lambda v: v if v in VALID_CAT else None),
    "rawSeverity":   ("raw_severity",  lambda v: _sanitize_text(v, MAX_SHORT_LEN)),
    "cvss":          ("cvss",          _parse_cvss),
    "cve":           ("cve",           lambda v: _sanitize_text(v, MAX_SHORT_LEN)),
    "stigId":        ("stig_id",       lambda v: _sanitize_text(v, MAX_SHORT_LEN)),
    "control":       ("control",       _sanitize_text),
    "poc":           ("poc",           _sanitize_text),
    "resources":     ("resources",     _sanitize_text),
    "scheduledDate": ("scheduled_date", _parse_date),
    "description":   ("description",   _sanitize_text),
    "comments":      ("comments",      _sanitize_text),
    "status":        ("status",        lambda v: v if v in VALID_STATUS else None),
    "residualRisk":  ("residual_risk", lambda v: v if v in VALID_RISK else None),
}

# M-5: fields that are NOT NULL in the schema. An explicit null on any of
# these in a PATCH body is rejected as 400 rather than bubbling into the
# UPDATE statement and producing a 500 on the NOT NULL constraint violation.
REQUIRED_FIELDS = frozenset({
    "weakness",
    "source",
    "cat",
    "poc",
    "scheduledDate",
})



def handle_update(event: dict, user_info: dict, poam_id: str) -> dict:
    """PATCH /poam/{id} — update mutable fields."""
    org_id   = _require_tenant(user_info)
    actor_id = user_info.get("user_id")

    try:
        body_raw = event.get("body") or "{}"
        body = json.loads(body_raw) if isinstance(body_raw, str) else body_raw
    except json.JSONDecodeError:
        return bad_request("Invalid JSON body", event=event)
    if not isinstance(body, dict):
        return bad_request("Body must be a JSON object", event=event)

    set_fragments: list[str] = []
    set_params: list = []

    for client_key, (db_col, parse_fn) in PATCHABLE.items():
        if client_key not in body:
            continue
        raw_val = body[client_key]

        # M-5: explicit null on a NOT NULL column returns 400, not 500.
        if raw_val is None and client_key in REQUIRED_FIELDS:
            return bad_request(
                f"'{client_key}' cannot be cleared (required field)",
                "INVALID_REQUIRED_FIELD",
                event=event,
            )

        parsed = parse_fn(raw_val)
        # Allow explicit null to clear an OPTIONAL field; reject invalid
        # non-null values.
        if parsed is None and raw_val not in (None, ""):
            return bad_request(f"Invalid value for '{client_key}'", "INVALID_FIELD", event=event)
        set_fragments.append(f"{db_col} = %s")
        set_params.append(parsed)

    # Special handling: milestones (JSONB array)
    if "milestones" in body:
        m = body["milestones"]
        if not isinstance(m, list):
            return bad_request("'milestones' must be an array", "INVALID_MILESTONES", event=event)
        try:
            m_json = json.dumps(m)
            if len(m_json.encode("utf-8")) > 32 * 1024:
                return bad_request("'milestones' exceeds 32KB", event=event)
        except (TypeError, ValueError):
            return bad_request("'milestones' must be JSON-serializable", event=event)
        set_fragments.append("milestones = %s::jsonb")
        set_params.append(m_json)

    # Special handling: completed_at auto-set when status flips to 'completed'
    if body.get("status") == "completed":
        set_fragments.append("completed_at = now()")

    if not set_fragments:
        return bad_request("No updatable fields in request body", event=event)

    set_fragments.append("updated_by = %s")
    set_params.append(actor_id)

    sql = f"""
        UPDATE poam
        SET {', '.join(set_fragments)}
        WHERE id = %s AND org_id = %s
        RETURNING *
    """
    set_params.extend([poam_id, org_id])

    try:
        row = db.insert_returning(sql, tuple(set_params))
        if not row:
            return err_response("POAM not found", status_code=404, error_code="NOT_FOUND", event=event)
        return success(_row_to_dict(row), event=event)
    except DBError:
        return internal_error("POAM update failed", event=event)


def handle_delete(event: dict, user_info: dict, poam_id: str) -> dict:
    """
    DELETE /poam/{id} — soft-delete by setting status='deferred'.

    Hard deletion of a POAM would create an AU-9 / CA-5 audit gap: the
    POA&M would show less work than was actually tracked. The role grant
    in 002_poam.sql REVOKEs DELETE at the Postgres layer anyway, so even
    if this handler bugged out, a hard DELETE would fail.
    """
    org_id   = _require_tenant(user_info)
    actor_id = user_info.get("user_id")
    try:
        row = db.insert_returning(
            """
            UPDATE poam
            SET status = 'deferred', updated_by = %s
            WHERE id = %s AND org_id = %s
            RETURNING id
            """,
            (actor_id, poam_id, org_id),
        )
        if not row:
            return err_response("POAM not found", status_code=404, error_code="NOT_FOUND", event=event)
        return success({"id": str(row["id"]), "status": "deferred"}, event=event)
    except DBError:
        return internal_error("POAM delete failed", event=event)


# ── Router ─────────────────────────────────────────────────────────────────

def lambda_handler(event: dict, context) -> dict:
    method = (event.get("httpMethod") or "").upper()
    if method == "OPTIONS":
        return success({}, status_code=204, event=event)

    try:
        user_info = _verify_caller(event)
        _require_tenant(user_info)
    except JWTVerificationError as e:
        logger.info("poam auth failed: %s", str(e))
        return unauthorized("Session expired or invalid", event=event)

    poam_id = _get_path_id(event)

    if method == "GET":
        if poam_id:
            return handle_get_one(event, user_info, poam_id)
        return handle_list(event, user_info)

    if method == "POST":
        if poam_id:
            return bad_request("POST does not take an id in the path", event=event)
        return handle_create(event, user_info)

    if method == "PATCH":
        if not poam_id:
            return bad_request("PATCH requires /poam/{id}", event=event)
        return handle_update(event, user_info, poam_id)

    if method == "DELETE":
        if not poam_id:
            return bad_request("DELETE requires /poam/{id}", event=event)
        return handle_delete(event, user_info, poam_id)

    return bad_request(f"Method {method} not supported", "METHOD_NOT_ALLOWED", event=event)
