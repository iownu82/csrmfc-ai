"""
BIS3 Defense - auth-me Lambda

Returns the currently authenticated user's information.
Validates the access token from the httpOnly cookie via JWT verification.
Does NOT call Cognito - purely validates the JWT signature against JWKS.

This is the most-called Lambda in the auth flow (frontend hits it on every
page load to check session validity).

Federal compliance:
    AC-3    Access Enforcement - JWT verification before returning user data
    AU-2    Audit Events - every session check logged (N-H-3)
    IA-2    Identification and Authentication
    SC-13   Cryptographic Protection - RS256 signature verification
"""

import logging
import sys

sys.path.insert(0, "/var/task")

from cognito_client import audit_log_attempt
from cookies import extract_auth_token
from jwt_verifier import (
    verify_id_token,
    verify_access_token,
    extract_user_info,
    JWTVerificationError,
)
from responses import success, unauthorized


logger = logging.getLogger()
logger.setLevel(logging.INFO)


def lambda_handler(event: dict, context) -> dict:
    """
    GET /auth/me

    Reads access token from cookies, verifies it, returns user info.

    Response (authenticated):
        {
            "user": {
                "user_id": "...",
                "username": "...",
                "email": "...",
                "groups": [...],
                "role": "...",
                "tenant_id": "..."
            }
        }

    Response (not authenticated):
        401 Unauthorized
    """
    request_id = context.aws_request_id if context else None

    # Step 1: Extract auth token from Authorization header (Bearer) or cookie.
    id_token, access_token = extract_auth_token(event)

    if not id_token and not access_token:
        # No credential presented. Expected when an unauthenticated page
        # mounts; still worth an audit row at INFO so AU-2 counts match
        # unauth probes against authenticated traffic.
        audit_log_attempt(
            event_type="session_check",
            success=False,
            error_code="NO_TOKEN",
            request_id=request_id,
        )
        return unauthorized("Not authenticated")

    # Step 2: Verify whichever token we have. Prefer ID token (Bearer or cookie)
    # since it carries email + custom attributes; fall back to access token cookie.
    try:
        if id_token:
            claims = verify_id_token(id_token)
        else:
            # Fallback for sessions issued before ID cookie was added
            claims = verify_access_token(access_token)
    except JWTVerificationError as e:
        logger.info("JWT verification failed: %s", str(e))
        # AU-2: a token that FAILED verification is a different animal from
        # no token at all — it's the shape an attacker leaves when probing
        # with an expired, forged, or stolen token.
        audit_log_attempt(
            event_type="session_check",
            success=False,
            error_code="JWT_INVALID",
            request_id=request_id,
            extra={"reason": type(e).__name__},
        )
        return unauthorized("Session expired or invalid")

    # Step 3: Extract safe user info from claims
    user_info = extract_user_info(claims)

    # AU-2: successful session check. username field normalizes on email so
    # it's the same column as login/logout audit rows.
    audit_log_attempt(
        event_type="session_check",
        success=True,
        username=user_info.get("email"),
        request_id=request_id,
        extra={
            "user_id": user_info.get("user_id"),
            "role": user_info.get("role"),
            "token_use": "id" if id_token else "access",
        },
    )

    return success({"user": user_info})

# Alias for Lambda's configured entry point: handler.handler
handler = lambda_handler
