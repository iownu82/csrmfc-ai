"""
BIS3 Defense — Shared Auth Helpers

Common JWT-verification + tenant extraction functions used by every
tenant-scoped Lambda (audit-logs, poam, sprs, and future handlers).

Before L-2 these were re-defined (identically) in every handler. Having
one source of truth means an auth-policy change propagates instantly to
every caller, and a 3PAO reviewing identity-flow controls reviews one
function, not three near-copies.

Federal compliance:
    IA-2    Identification and Authentication
    IA-5    Authenticator Management
    AC-3    Access Enforcement — tenant filter is only as safe as the
            function that produces it
    AC-4    Information Flow Enforcement — tenant_id boundary enforced
            at one point, not repeated
    SA-3    Development Process — code reuse reduces defect surface
"""

from typing import Any

from cookies import extract_auth_token
from jwt_verifier import (
    JWTVerificationError,
    extract_user_info,
    verify_access_token,
    verify_id_token,
)


class TenantContextError(JWTVerificationError):
    """Raised when a verified token lacks the tenant context required to serve."""


def verify_caller(event: dict[str, Any]) -> dict[str, Any]:
    """
    Verify the request's JWT (from Authorization: Bearer OR cookie) and
    return the user_info dict.

    Prefers the ID token when both are present because ID tokens carry
    custom:tenant_id and custom:role; access tokens carry neither.

    Raises JWTVerificationError on any failure. Callers translate to a
    401 Unauthorized response.
    """
    id_token, access_token = extract_auth_token(event)
    if not id_token and not access_token:
        raise JWTVerificationError("No token")

    if id_token:
        claims = verify_id_token(id_token)
    else:
        claims = verify_access_token(access_token)

    return extract_user_info(claims)


def require_tenant(user_info: dict[str, Any]) -> str:
    """
    Return tenant_id (org_id) or raise TenantContextError.

    After M-7, extract_user_info's tenant_id is already UUID-shape
    validated — a non-UUID claim yields None here, producing a
    TenantContextError, producing a 401. A caller never sees an
    invalidly-shaped org_id reach SQL.
    """
    tid = user_info.get("tenant_id")
    if not tid:
        raise TenantContextError("No tenant context")
    return tid
