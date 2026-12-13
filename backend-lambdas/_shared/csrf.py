"""
BIS3 Defense — CSRF Protection (double-submit cookie pattern)

When session authentication is carried in cookies instead of a bearer header,
the browser automatically attaches those cookies to every request to our
origin, including requests triggered by a malicious page on another origin.
That is the CSRF vector. The double-submit cookie pattern blocks it:

  1. On login the server issues a random CSRF token in a NON-httpOnly cookie
     (so JS can read it). Already built by cookies.build_csrf_cookie().
  2. Frontend JS reads bis3_csrf cookie value and sends it back in the
     X-CSRF-Token header on every state-changing request.
  3. On the server, verify_csrf() (below) rejects any state-changing
     request where the cookie value and the header value do not match
     byte-for-byte.

The attacker on another origin CAN cause the bis3_csrf cookie to be sent
(it's a cookie, not httpOnly), but CANNOT read it (SameSite=Strict blocks
the cross-origin reads that would let them forge the matching header). So
the two values are impossible for the attacker to align.

Federal compliance:
    AC-4     Information Flow Enforcement (CSRF protects cross-origin flows)
    SC-23    Session Authenticity (session is tied to the origin that owns it)
    SI-10    Information Input Validation (reject requests with mismatched CSRF)

Usage:
    from csrf import verify_csrf, generate_csrf_token, CSRFError

    # In a state-changing handler:
    try:
        verify_csrf(event)
    except CSRFError as e:
        return forbidden(event, str(e), allowed_methods="POST,OPTIONS")

    # In auth-login (issue a fresh token after successful auth):
    csrf_token = generate_csrf_token()
    cookies = build_session_cookies(access, refresh, csrf_token, id_token=id_tok)
"""

import hmac
import os
import secrets

from cookies import CSRF_COOKIE, parse_cookies


class CSRFError(Exception):
    """Raised when CSRF validation fails."""


# State-changing HTTP methods — CSRF check applies here. GET/HEAD/OPTIONS
# are read-only by HTTP semantics and are never state-changing in this API
# (we return 405 if a client tries to use GET to mutate state).
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Allow-list of routes exempt from CSRF — login flow is bootstrapping the
# session and does not yet have a CSRF cookie for the client to echo. Add
# routes here with care; each exemption is an audit finding risk unless the
# route is genuinely pre-session (no cookies exist yet) or is an explicit
# CORS-safe public endpoint.
_DEFAULT_EXEMPT_PATHS = frozenset({
    "/auth/login",
    "/auth/verify-srp",
    "/auth/forgot-password",
    "/auth/reset-password",
    "/auth/passkey/auth/options",
    "/auth/passkey/auth/verify",
    "/auth/passkey/register/options",  # public step pre-session
    "/healthz",
})

# Operator may extend the exempt set via env var (comma-separated list of
# path prefixes). Use sparingly; document every addition in the SSP.
_env_exempt = os.environ.get("CSRF_EXEMPT_PATHS", "")
_EXEMPT_PATHS = _DEFAULT_EXEMPT_PATHS | frozenset(
    p.strip() for p in _env_exempt.split(",") if p.strip()
)

# Token length. 32 bytes of CSPRNG → 256 bits of entropy → infeasible to
# guess even under forever-long online-guess adversary. Rendered as URL-safe
# base64 for ease of cookie transport.
_CSRF_TOKEN_BYTES = 32


def generate_csrf_token() -> str:
    """
    Generate a fresh CSRF token for a newly-authenticated session.

    Returns:
        URL-safe base64 string, 43 chars long (no padding).
    """
    return secrets.token_urlsafe(_CSRF_TOKEN_BYTES)


def _request_method(event: dict) -> str:
    """Pull the HTTP method from an API Gateway proxy event."""
    return (
        event.get("httpMethod")
        or event.get("requestContext", {}).get("http", {}).get("method", "")
        or ""
    ).upper()


def _request_path(event: dict) -> str:
    """Pull the request path (without stage prefix) from an API Gateway event."""
    # REST API v1 puts the resource path under 'resource'; proxy gives 'path'.
    # Prefer 'resource' (the matched route pattern) if present, fall back to 'path'.
    return (
        event.get("resource")
        or event.get("path")
        or event.get("requestContext", {}).get("http", {}).get("path", "")
        or "/"
    )


def _header_value(event: dict, name: str) -> str | None:
    """
    Read a header value case-insensitively, checking singleValueHeaders and
    multiValueHeaders. Returns None if absent.
    """
    headers = event.get("headers") or {}
    for k, v in headers.items():
        if k.lower() == name.lower() and v:
            return v

    multi = event.get("multiValueHeaders") or {}
    for k, vs in multi.items():
        if k.lower() == name.lower() and vs:
            return vs[0]

    return None


def _path_is_exempt(path: str) -> bool:
    """Return True if the request path matches any configured exempt prefix."""
    for exempt in _EXEMPT_PATHS:
        if path == exempt or path.startswith(exempt + "/"):
            return True
    return False


def verify_csrf(event: dict) -> None:
    """
    Verify CSRF for a state-changing request. Raises CSRFError if invalid.

    Rules:
      - GET/HEAD/OPTIONS pass unconditionally (read-only).
      - Requests on exempt paths pass unconditionally.
      - Requests carrying ONLY an Authorization: Bearer header (no bis3_* cookies)
        pass — these are API clients, not browsers, and are not CSRF-exposed.
      - For everything else: the bis3_csrf cookie value MUST match the
        X-CSRF-Token header value, compared with hmac.compare_digest (timing-safe).

    Args:
        event: API Gateway proxy event.

    Raises:
        CSRFError: with a short message if CSRF verification fails. The
            message is safe to return in a forbidden() body — it names what
            failed, not any secret value.
    """
    method = _request_method(event)
    if method not in _STATE_CHANGING_METHODS:
        return

    path = _request_path(event)
    if _path_is_exempt(path):
        return

    # Bearer-only clients (no session cookies at all) are API callers, not
    # browser sessions. CSRF does not apply to them. Detect by: Authorization
    # header set AND no bis3_* cookies present.
    auth_header = _header_value(event, "Authorization") or ""
    cookies = parse_cookies(event)
    has_session_cookie = any(
        name in cookies for name in ("bis3_access", "bis3_id", "bis3_refresh")
    )
    if auth_header.lower().startswith("bearer ") and not has_session_cookie:
        return

    # Session is cookie-bound: enforce double-submit.
    header_token = _header_value(event, "X-CSRF-Token")
    cookie_token = cookies.get(CSRF_COOKIE)

    if not header_token:
        raise CSRFError("CSRF header missing")
    if not cookie_token:
        raise CSRFError("CSRF cookie missing")

    if not hmac.compare_digest(header_token, cookie_token):
        raise CSRFError("CSRF token mismatch")
