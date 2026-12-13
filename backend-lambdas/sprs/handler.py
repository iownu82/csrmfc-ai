"""
BIS3 Defense - sprs Lambda

Load/save a NIST SP 800-171 self-assessment (SPRS record) keyed by
(org_id, system_id). Backs the SPRSCalculator component.

Routes:
    GET /sprs/{system_id}      Fetch a single assessment
    PUT /sprs/{system_id}      Upsert (creates if missing, replaces if present)

Authentication:
    Cognito JWT required. org_id comes from custom:tenant_id claim and is
    never trusted from the body. updated_by comes from the verified sub.

Federal compliance:
    CA-2  Security Assessments
    AU-10 Non-repudiation - updated_by bound to JWT sub
    AC-3  Access Enforcement - org isolation on every query
"""

import json
import logging
import re
import sys

sys.path.insert(0, "/var/task")

from cookies import extract_auth_token
from jwt_verifier import (
    verify_access_token,
    verify_id_token,
    extract_user_info,
    JWTVerificationError,
)
from responses import success, unauthorized, bad_request, internal_error, error as err_response
import db
from db import DBError


logger = logging.getLogger()
logger.setLevel(logging.INFO)


# ── Validation ─────────────────────────────────────────────────────────────
# system_id is a free-form string (frontend uses "default", "ftn", custom slugs).
# Limit to a safe set so we never persist path-traversal or control characters.
SYSTEM_ID_RE = re.compile(r"^[A-Za-z0-9_\-.:]{1,128}$")

# Payload size caps
MAX_STATUSES_BYTES = 128 * 1024   # 128KB (NIST 171 has 110 practices; plenty of headroom)
MAX_METADATA_BYTES =  32 * 1024


def _verify_caller(event: dict) -> dict:
    id_token, access_token = extract_auth_token(event)
    if not id_token and not access_token:
        raise JWTVerificationError("No token")
    claims = verify_id_token(id_token) if id_token else verify_access_token(access_token)
    return extract_user_info(claims)


def _require_tenant(user_info: dict) -> str:
    tid = user_info.get("tenant_id")
    if not tid:
        raise JWTVerificationError("No tenant context")
    return tid


def _get_system_id(event: dict) -> str | None:
    params = event.get("pathParameters") or {}
    raw = params.get("system_id") or params.get("systemId") or params.get("proxy")
    if not raw:
        return None
    raw = raw.split("/")[0]
    return raw if SYSTEM_ID_RE.match(raw) else None


def _row_to_dict(row: dict) -> dict:
    """Match the frontend shape — statuses, metadata, systemId at top level."""
    return {
        "systemId":  row["system_id"],
        "statuses":  row.get("statuses") or {},
        "metadata":  row.get("metadata") or {},
        "updatedAt": row["updated_at"].isoformat() if row.get("updated_at") else None,
        "updatedBy": str(row["updated_by"]) if row.get("updated_by") else None,
    }


def handle_get(event: dict, user_info: dict, system_id: str) -> dict:
    org_id = _require_tenant(user_info)
    try:
        row = db.fetch_one(
            """SELECT system_id, statuses, metadata, updated_at, updated_by
               FROM sprs_assessment
               WHERE org_id = %s AND system_id = %s""",
            (org_id, system_id),
        )
        if not row:
            # Frontend treats null as "no assessment yet" — return 404 with empty body
            return err_response("No assessment found", status_code=404, error_code="NOT_FOUND", event=event)
        return success(_row_to_dict(row, event=event))
    except DBError:
        return internal_error("SPRS fetch failed", event=event)


def handle_put(event: dict, user_info: dict, system_id: str) -> dict:
    org_id   = _require_tenant(user_info)
    actor_id = user_info.get("user_id")

    try:
        body_raw = event.get("body") or "{}"
        body = json.loads(body_raw) if isinstance(body_raw, str) else body_raw
    except json.JSONDecodeError:
        return bad_request("Invalid JSON body", event=event)
    if not isinstance(body, dict):
        return bad_request("Body must be a JSON object", event=event)

    statuses = body.get("statuses")
    if statuses is None:
        statuses = {}
    if not isinstance(statuses, dict):
        return bad_request("'statuses' must be an object", "INVALID_STATUSES", event=event)
    statuses_json = json.dumps(statuses)
    if len(statuses_json.encode("utf-8")) > MAX_STATUSES_BYTES:
        return bad_request("'statuses' exceeds 128KB", "STATUSES_TOO_LARGE", event=event)

    metadata = body.get("metadata")
    if metadata is None:
        metadata = {}
    if not isinstance(metadata, dict):
        return bad_request("'metadata' must be an object", "INVALID_METADATA", event=event)
    metadata_json = json.dumps(metadata)
    if len(metadata_json.encode("utf-8")) > MAX_METADATA_BYTES:
        return bad_request("'metadata' exceeds 32KB", "METADATA_TOO_LARGE", event=event)

    # Note: a system_id in the body is ignored. The URL path is authoritative,
    # so a client cannot write to one path while naming another in the body.
    try:
        row = db.insert_returning(
            """
            INSERT INTO sprs_assessment
                (org_id, system_id, statuses, metadata, created_by, updated_by)
            VALUES (%s, %s, %s::jsonb, %s::jsonb, %s, %s)
            ON CONFLICT (org_id, system_id) DO UPDATE SET
                statuses   = EXCLUDED.statuses,
                metadata   = EXCLUDED.metadata,
                updated_by = EXCLUDED.updated_by
            RETURNING system_id, statuses, metadata, updated_at, updated_by
            """,
            (org_id, system_id, statuses_json, metadata_json, actor_id, actor_id),
        )
        return success(_row_to_dict(row, event=event))
    except DBError:
        return internal_error("SPRS save failed", event=event)


def lambda_handler(event: dict, context) -> dict:
    method = (event.get("httpMethod") or "").upper()
    if method == "OPTIONS":
        return success({}, status_code=204, event=event)

    try:
        user_info = _verify_caller(event)
        _require_tenant(user_info)
    except JWTVerificationError as e:
        logger.info("sprs auth failed: %s", str(e))
        return unauthorized("Session expired or invalid", event=event)

    system_id = _get_system_id(event)
    if not system_id:
        return bad_request(
            "Path must include a valid system_id: [A-Za-z0-9_\\-.:]{1,128}",
            "INVALID_SYSTEM_ID",
            event=event,
        )

    if method == "GET":
        return handle_get(event, user_info, system_id)
    if method == "PUT":
        return handle_put(event, user_info, system_id)

    return bad_request(f"Method {method} not supported", "METHOD_NOT_ALLOWED", event=event)
