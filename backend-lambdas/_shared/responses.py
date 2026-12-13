"""
BIS3 Defense - Auth API Response Builders

Provides standardized response builders for API Gateway proxy integration.
All responses include federally-required security headers by default.

Federal compliance:
    AU-3   Content of Audit Records - structured response codes for log analysis
    SC-8   Transmission Confidentiality - HSTS forces HTTPS
    SC-13  Cryptographic Protection - HSTS+TLS only
    SI-10  Information Input Validation - explicit content type validation
"""

import json
import os
from typing import Any, Optional


# Allowlist of origins allowed to make cross-origin API calls. Set via
# Lambda env var ALLOWED_ORIGINS as a comma-separated list, e.g.:
#   ALLOWED_ORIGINS=https://app.csrmfc.com,https://staging.csrmfc.com
# No default — if the env var is unset, the response omits the
# Access-Control-Allow-Origin header entirely and the browser blocks the
# cross-origin request. Fails closed (SC-7 boundary protection).
_ALLOWED_ORIGINS = frozenset(
    o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()
)


def _resolve_origin(event: Optional[dict[str, Any]]) -> Optional[str]:
    """
    Echo the request Origin only when it's in the allowlist.
    Returns None otherwise — caller omits Access-Control-Allow-Origin,
    which causes the browser to block the cross-origin response.
    """
    if not event or not _ALLOWED_ORIGINS:
        return None
    headers = event.get("headers") or {}
    # API Gateway REST API lowercases headers; defensive on both forms
    origin = headers.get("Origin") or headers.get("origin")
    if origin and origin in _ALLOWED_ORIGINS:
        return origin
    return None




# Security headers applied to ALL API responses by default.
# NIST 800-53 SC-7 / SC-8 / SI-10 / OWASP ASVS 4.0 §14 baseline.
#
# CORS headers (Access-Control-Allow-Origin, -Methods, -Headers, Vary) are
# NOT in this baseline — they are added dynamically by _build_response when
# the request's Origin is in the ALLOWED_ORIGINS env-var allowlist. This
# fails closed: if ALLOWED_ORIGINS is unset or the request's Origin isn't
# on it, no CORS header is sent and the browser blocks the response.
# Fixes CRITICAL finding C-5 from 2026-12-12 audit.
_DEFAULT_SECURITY_HEADERS = {
    "Content-Type": "application/json",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Pragma": "no-cache",
    # CSP: deny everything by default. Each Lambda can override if needed.
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
}

# Minimum set of request headers allowed cross-origin. Trimmed from the
# earlier wildcard — Authorization (Bearer), Content-Type (POST bodies),
# and a CSRF-mitigation header reserved for a future double-submit pattern.
# Omitting X-Amz-* / X-Api-Key because the frontend never uses them.
_ALLOWED_CORS_HEADERS = "Content-Type,Authorization,X-CSRF-Token"
# Per-route Methods are set by each handler via extra_headers when needed;
# default assumes only GET/POST/OPTIONS for the simplest surfaces.
_DEFAULT_CORS_METHODS = "GET,POST,OPTIONS"

# H-8 cookie-auth feature flag. When USE_COOKIE_AUTH=1 is set on the Lambda,
# cross-origin responses carry Access-Control-Allow-Credentials: true so the
# browser attaches httpOnly session cookies. Default off — we still support
# the Authorization: Bearer flow for API clients, and only flip this on per
# Lambda once that Lambda's route is served to a cookie-aware frontend.
# Documented cutover procedure: docs/architecture/httpOnly-cookies-migration.md
_USE_COOKIE_AUTH = os.environ.get("USE_COOKIE_AUTH", "") == "1"


def _build_response(
    status_code: int,
    body: dict[str, Any],
    *,
    extra_headers: Optional[dict[str, str]] = None,
    cookies: Optional[list[str]] = None,
    event: Optional[dict[str, Any]] = None,
    allowed_methods: Optional[str] = None,
) -> dict[str, Any]:
    """
    Internal response builder. All public response functions wrap this.

    Args:
        status_code: HTTP status (200, 400, 401, etc.)
        body: dict to JSON-serialize as response body
        extra_headers: additional headers (merged with security defaults)
        cookies: list of fully-formed Set-Cookie header values (already including all attributes)
        event: the API Gateway event dict, used to echo the request Origin
               back ONLY if it's in the ALLOWED_ORIGINS env-var allowlist.
               Omit for unit tests; omit in non-browser contexts.
        allowed_methods: optional comma-separated HTTP methods string for
               the Access-Control-Allow-Methods header on this route.
               Defaults to GET,POST,OPTIONS.

    Returns:
        API Gateway proxy response dict
    """
    headers = dict(_DEFAULT_SECURITY_HEADERS)
    if extra_headers:
        headers.update(extra_headers)

    # Dynamic CORS — only when Origin is in allowlist.
    origin = _resolve_origin(event)
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Headers"] = _ALLOWED_CORS_HEADERS
        headers["Access-Control-Allow-Methods"] = allowed_methods or _DEFAULT_CORS_METHODS
        # Vary signals to caches that the response differs by Origin header
        headers["Vary"] = "Origin"
        # Credentials: on when USE_COOKIE_AUTH flag is set (H-8 cookie cutover).
        # When false, the browser must use Authorization: Bearer; cookies
        # would be ignored. Flipping this per-env lets us roll cookie auth
        # out incrementally without touching the Lambda code.
        headers["Access-Control-Allow-Credentials"] = "true" if _USE_COOKIE_AUTH else "false"

    response = {
        "statusCode": status_code,
        "headers": headers,
        "body": json.dumps(body, default=str),
    }

    # API Gateway REST API supports multiValueHeaders for multiple Set-Cookie
    if cookies:
        response["multiValueHeaders"] = {
            **{k: [v] for k, v in headers.items()},
            "Set-Cookie": cookies,
        }
        # Remove single-value headers when using multiValueHeaders
        del response["headers"]

    return response


def success(
    data: Optional[dict[str, Any]] = None,
    *,
    cookies: Optional[list[str]] = None,
    status_code: int = 200,
    event: Optional[dict[str, Any]] = None,
    allowed_methods: Optional[str] = None,
) -> dict[str, Any]:
    """
    Build a successful response (200 by default).

    Args:
        data: response body data (defaults to {"status": "ok"})
        cookies: optional list of Set-Cookie header values
        status_code: HTTP status (200, 201, 204)
        event: pass the Lambda event so CORS origin echo works
        allowed_methods: per-route method list for Access-Control-Allow-Methods
    """
    body = data if data is not None else {"status": "ok"}
    return _build_response(status_code, body, cookies=cookies, event=event,
                           allowed_methods=allowed_methods)


def error(
    message: str,
    *,
    status_code: int = 400,
    error_code: Optional[str] = None,
    extra_headers: Optional[dict[str, str]] = None,
    event: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """
    Build an error response.

    IMPORTANT - SECURITY: Error messages MUST NOT leak internal details
    (stack traces, database errors, AWS resource IDs, etc.). Use
    user-safe messages here. Log detailed errors separately to CloudWatch
    using the audit_log() function.

    Args:
        message: user-safe error description
        status_code: HTTP status (400, 401, 403, 404, 429, 500)
        error_code: optional machine-readable error code (e.g. "INVALID_CREDENTIALS")
        extra_headers: e.g. WWW-Authenticate for 401
        event: pass the Lambda event so CORS origin echo works
    """
    body = {"error": message}
    if error_code:
        body["code"] = error_code
    return _build_response(status_code, body, extra_headers=extra_headers, event=event)


# Common error responses with predefined messages (DRY)
def unauthorized(message: str = "Authentication required",
    event: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """401 Unauthorized."""
    return error(message, status_code=401, error_code="UNAUTHORIZED", event=event)


def forbidden(message: str = "Access denied",
    event: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """403 Forbidden."""
    return error(message, status_code=403, error_code="FORBIDDEN", event=event)


def bad_request(message: str = "Invalid request", error_code: Optional[str] = None,
    event: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """400 Bad Request."""
    return error(message, status_code=400, error_code=error_code or "BAD_REQUEST", event=event)


def too_many_requests(message: str = "Too many requests",
    event: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """429 Too Many Requests."""
    return error(message, status_code=429, error_code="RATE_LIMITED", event=event)


def internal_error(message: str = "An internal error occurred",
    event: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """
    500 Internal Server Error.

    SECURITY: Use this for unexpected exceptions. NEVER include the actual
    exception details in the response - log them separately and return a
    generic message to the client.
    """
    return error(message, status_code=500, error_code="INTERNAL_ERROR", event=event)

