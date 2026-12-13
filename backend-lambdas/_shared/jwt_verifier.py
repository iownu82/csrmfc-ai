"""
BIS3 Defense - JWT Verification

Verifies Cognito-issued JWT tokens by validating:
1. Signature using Cognito's public JWKS (JSON Web Key Set)
2. Issuer (iss claim) matches our user pool
3. Audience (aud or client_id claim) matches our app client
4. Expiration (exp claim) hasn't passed
5. Token use (token_use claim) is the expected type ('access' or 'id')

CRITICAL SECURITY NOTES:
- JWKS is fetched from Cognito on Lambda cold start and cached for the Lambda lifetime
- The 'kid' (key ID) in the JWT header tells us which JWKS key to use
- Cognito rotates signing keys; if we see a kid we don't have, we re-fetch JWKS
- We use authlib because python-jose is unmaintained and carries CVE-2024-33663
  (algorithm confusion) and CVE-2024-33664 (JWE DoS). authlib is actively
  maintained by the Flask ecosystem maintainers and ships the same JOSE
  primitives with a safer default posture (algorithms must be an allowlist,
  claims validation is explicit). Fixes CRIT finding H-2.

Federal compliance:
    IA-2     Identification and Authentication - JWT IS the auth mechanism
    IA-2(8)  Replay-resistant Authentication - exp claim prevents replay
    IA-5     Authenticator Management - rotation via Cognito JWKS rotation
    SC-12    Cryptographic Key Management - asymmetric keys via Cognito
    SC-13    Cryptographic Protection - RS256 signature
    SC-23    Session Authenticity - signed JWTs proving identity
    AU-2     Audit Events - failed verifications logged
    SA-15    Development Process Standards - supply-chain hygiene (H-2)
"""

import base64
import binascii
import json
import os
import time
from typing import Any, Optional
from urllib.request import urlopen
from urllib.error import URLError

# authlib replaces python-jose. We only need JOSE primitives (JWT + JWK), not
# any of authlib's OAuth2/OIDC client layers. The explicit algorithms
# allowlist on JsonWebToken(...) is the key safety improvement over
# jose.jwt.decode(), where algorithms is per-call and easy to omit.
from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import (
    BadSignatureError,
    DecodeError,
    ExpiredTokenError,
    InvalidClaimError,
    JoseError,
    MissingClaimError,
)


# Cognito User Pool config (from environment variables set by Terraform).
# NO DEFAULTS. If either env var is unset the Lambda fails fast at cold-start
# instead of silently accepting tokens from whatever pool the default pointed
# at. Fixes CRIT finding H-6 — hardcoded defaults could cause a prod Lambda
# to accept dev-pool tokens on a misconfigured env, which is a tenant-crossing
# bug. Controls: IA-5, CM-6, SC-3.
USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "")
USER_POOL_CLIENT_ID = os.environ.get("COGNITO_USER_POOL_CLIENT_ID", "")
AWS_REGION = os.environ.get("AWS_REGION", "us-gov-west-1")

if not USER_POOL_ID or not USER_POOL_CLIENT_ID:
    raise RuntimeError(
        "jwt_verifier: COGNITO_USER_POOL_ID and COGNITO_USER_POOL_CLIENT_ID "
        "env vars are required. Set them in the SAM template's Lambda "
        "Environment block. Refusing to serve to avoid accepting tokens "
        "from an unintended pool (H-6 / IA-5 / CM-6)."
    )

# Cognito issues tokens with this issuer URL
COGNITO_ISSUER = f"https://cognito-idp.{AWS_REGION}.amazonaws.com/{USER_POOL_ID}"

# JWKS URL (public keys to verify token signatures)
JWKS_URL = f"{COGNITO_ISSUER}/.well-known/jwks.json"

# authlib JWT decoder — algorithm allowlist is pinned at construction time.
# Only RS256 is accepted; any token header claiming a different alg (HS256,
# none, etc.) is rejected by authlib before signature verification runs. This
# is defense-in-depth against algorithm-confusion attacks of the kind that
# plagued older JOSE implementations.
_JWT_DECODER = JsonWebToken(algorithms=["RS256"])

# Cache JWKS in module-level dict; Lambda invocations within same execution
# environment reuse this. Cleared on cold starts.
_jwks_cache: Optional[dict[str, Any]] = None
_jwks_fetch_time: float = 0


class JWTVerificationError(Exception):
    """Raised when JWT verification fails for any reason."""
    pass


def _fetch_jwks(force_refresh: bool = False) -> dict[str, Any]:
    """
    Fetch JWKS from Cognito and cache it.

    Args:
        force_refresh: bypass cache (used when we see an unknown kid)

    Returns:
        JWKS dict with 'keys' list

    Raises:
        JWTVerificationError: if JWKS fetch fails
    """
    global _jwks_cache, _jwks_fetch_time

    # Use cache if available and not forcing refresh
    if _jwks_cache is not None and not force_refresh:
        return _jwks_cache

    try:
        # 5-second timeout - Cognito JWKS is fast; if it's slow something is wrong
        with urlopen(JWKS_URL, timeout=5) as response:
            jwks_raw = response.read().decode("utf-8")
            _jwks_cache = json.loads(jwks_raw)
            _jwks_fetch_time = time.time()
            return _jwks_cache
    except (URLError, json.JSONDecodeError, OSError) as e:
        raise JWTVerificationError(f"Failed to fetch JWKS: {type(e).__name__}")


def _find_signing_key(kid: str, force_refresh: bool = False) -> dict[str, Any]:
    """
    Find the JWKS key matching the JWT's 'kid' header.

    Args:
        kid: Key ID from the JWT header
        force_refresh: bypass JWKS cache and fetch fresh keys

    Returns:
        JWKS key dict suitable for JsonWebKey.import_key()

    Raises:
        JWTVerificationError: if no matching key found even after refresh
    """
    jwks = _fetch_jwks(force_refresh=force_refresh)

    for key in jwks.get("keys", []):
        if key.get("kid") == kid:
            return key

    # If kid not in cached JWKS and we haven't already refreshed, try once more
    # (Cognito may have rotated keys since cache)
    if not force_refresh:
        return _find_signing_key(kid, force_refresh=True)

    raise JWTVerificationError(f"JWT signed with unknown key (kid={kid})")


def _get_unverified_header(token: str) -> dict[str, Any]:
    """
    Decode a JWT header without signature verification.

    SECURITY: the header is used ONLY to look up which JWKS key to use for
    the real signature verification that follows. We never trust any claim
    read here. authlib's public API does not expose an unverified-header
    helper (by design — it funnels everything through the verifier), so we
    parse the base64url-encoded header ourselves. The only risk from a
    malformed header is a lookup miss, which gets rejected downstream.

    Args:
        token: the full JWT string

    Returns:
        decoded header as dict

    Raises:
        JWTVerificationError: if the token is malformed or the header is not
            valid base64url-encoded JSON
    """
    if not token or not isinstance(token, str):
        raise JWTVerificationError("No token provided")

    parts = token.split(".")
    if len(parts) != 3:
        raise JWTVerificationError("Malformed JWT: expected 3 segments")

    header_b64 = parts[0]
    # base64url needs padding restored to a multiple of 4
    header_b64 += "=" * (-len(header_b64) % 4)

    try:
        header_bytes = base64.urlsafe_b64decode(header_b64)
        header = json.loads(header_bytes)
    except (binascii.Error, ValueError, json.JSONDecodeError) as e:
        raise JWTVerificationError(f"Malformed JWT header: {type(e).__name__}")

    if not isinstance(header, dict):
        raise JWTVerificationError("JWT header is not a JSON object")

    return header


def verify_token(
    token: str,
    *,
    expected_use: str = "access",
) -> dict[str, Any]:
    """
    Verify a Cognito JWT token and return its claims.

    Validates: signature, issuer, expiration, token_use, and (for access tokens)
    client_id. For ID tokens the 'aud' claim is also validated against
    USER_POOL_CLIENT_ID.

    Args:
        token: the JWT string (e.g. from a cookie or Authorization header)
        expected_use: 'access' (for API auth) or 'id' (for identity claims)

    Returns:
        dict of token claims (sub, email, cognito:groups, custom:role, etc.)

    Raises:
        JWTVerificationError: if any verification step fails
    """
    if not token or not isinstance(token, str):
        raise JWTVerificationError("No token provided")

    # Step 1: Decode unverified header to get kid
    unverified_header = _get_unverified_header(token)
    kid = unverified_header.get("kid")
    if not kid:
        raise JWTVerificationError("JWT header missing 'kid'")

    # Step 2: Find the signing key from JWKS
    signing_key_jwk = _find_signing_key(kid)

    # Step 3: Verify signature + standard claims
    # authlib's JsonWebToken(algorithms=["RS256"]) enforces the RS256 allowlist
    # at decoder construction time, blocking algorithm-confusion attacks
    # before the signature step runs. claims_options drives iss/aud checks;
    # claims.validate() runs exp/nbf/iat.
    #
    # For access tokens: aud is NOT in a Cognito access-token JWT (that's
    # Cognito-specific behavior), so we verify client_id manually after
    # decode.
    # For id tokens: aud IS the client_id - validate it via claims_options.
    claims_options: dict[str, Any] = {
        "iss": {"essential": True, "value": COGNITO_ISSUER},
    }
    if expected_use == "id":
        claims_options["aud"] = {"essential": True, "value": USER_POOL_CLIENT_ID}

    try:
        key = JsonWebKey.import_key(signing_key_jwk)
        claims = _JWT_DECODER.decode(
            token,
            key,
            claims_options=claims_options,
        )
        # Runs exp/nbf/iat plus the iss/aud rules above.
        claims.validate(now=int(time.time()), leeway=0)
    except ExpiredTokenError:
        raise JWTVerificationError("Token expired")
    except (
        BadSignatureError,
        DecodeError,
        InvalidClaimError,
        MissingClaimError,
        JoseError,
        ValueError,
    ) as e:
        raise JWTVerificationError(f"JWT verification failed: {type(e).__name__}")

    # Step 4: Verify token_use claim matches expected
    actual_use = claims.get("token_use")
    if actual_use != expected_use:
        raise JWTVerificationError(
            f"Wrong token type (expected '{expected_use}', got '{actual_use}')"
        )

    # Step 5: For access tokens, verify client_id (Cognito-specific — access
    # tokens carry client_id instead of aud).
    if expected_use == "access":
        actual_client_id = claims.get("client_id")
        if actual_client_id != USER_POOL_CLIENT_ID:
            raise JWTVerificationError("Token issued for different client")

    # authlib's JWTClaims is dict-like but not a plain dict; normalize to a
    # real dict so callers can json.dumps() it, mutate it, or assume stable
    # dict semantics the way they did under python-jose.
    return dict(claims)


def verify_access_token(token: str) -> dict[str, Any]:
    """Convenience wrapper for verifying an access token."""
    return verify_token(token, expected_use="access")


def verify_id_token(token: str) -> dict[str, Any]:
    """Convenience wrapper for verifying an id token."""
    return verify_token(token, expected_use="id")


# RFC 4122 UUID (any version) — match hex chars + dashes in the standard
# 8-4-4-4-12 shape. Case-insensitive. Matches v1/v4/v5 and nil UUID.
# M-7: defense-in-depth on tenant_id. Cognito is the source of truth but
# a defective JWT with a non-UUID custom:tenant_id would otherwise flow
# straight into SQL queries via org_id filters.
import re as _re
_UUID_RE = _re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    _re.IGNORECASE,
)


def _validated_uuid(value: Any) -> Optional[str]:
    """Return value if it's a UUID-shaped string, else None (fail-closed)."""
    if not isinstance(value, str):
        return None
    if not _UUID_RE.match(value):
        return None
    return value


def extract_user_info(claims: dict[str, Any]) -> dict[str, Any]:
    """
    Extract user-relevant claims from verified JWT for response payloads.

    Returns only safe-to-expose user info; never includes raw token data.

    M-7: tenant_id is UUID-shape validated. A JWT with a non-UUID
    custom:tenant_id yields tenant_id = None, which tenancy-scoped
    handlers treat as "no tenant" and reject with 401. Belt-and-suspenders
    on top of the Cognito-side guarantee.
    """
    sub = claims.get("sub")
    user_id = sub if isinstance(sub, str) and _UUID_RE.match(sub) else None

    return {
        "user_id":   user_id,
        "username":  claims.get("username") or claims.get("cognito:username"),
        "email":     claims.get("email"),
        "groups":    claims.get("cognito:groups", []),
        "role":      claims.get("custom:role"),
        "tenant_id": _validated_uuid(claims.get("custom:tenant_id")),
    }
