"""
BIS3 Defense - RDS Postgres Connection Helper

Thin wrapper around psycopg2 providing connection reuse across Lambda
invocations and credential retrieval from AWS Secrets Manager.

DESIGN DECISIONS:
  1. Credentials from Secrets Manager, NOT environment variables or IAM auth.
     - Env vars: visible in Lambda console, not rotatable without redeploy.
     - IAM auth: cleaner long-term but needs RDS cluster config + extra IAM
       role wiring; Secrets Manager works today with the RDS defaults Fred
       already has (master user/password). Switch to IAM auth in a later
       pass when RDS extra config is set up.
     - Secrets Manager: rotatable, scoped by IAM, standard AWS pattern.

  2. Connection reuse across invocations.
     Lambda keeps the execution environment warm between invocations (often
     for minutes). Opening a new psycopg2 connection every call wastes
     100-500ms. We cache the connection at module scope and ping it before
     each use; if it died (timeout, failover), we open a fresh one.

  3. psycopg2-binary, NOT psycopg2.
     The -binary variant ships pre-built with libpq so the Lambda layer
     doesn't need to include C build tooling. Not recommended for prod
     *inside EC2/ECS* but standard for Lambda deployments.

  4. RealDictCursor by default — rows come back as dicts not tuples, which
     JSON-serializes naturally in response bodies.

Federal compliance:
    SC-8    Transmission Confidentiality - sslmode=require enforces TLS
    SC-13   Cryptographic Protection - FIPS endpoint for Secrets Manager
    SC-28   Protection of Information at Rest - RDS storage encryption (configured in Terraform)
    AU-9    Protection of Audit Information - connection logs go to CloudWatch
    IA-5    Authenticator Management - credentials in Secrets Manager, rotatable
"""

import json
import logging
import os
from typing import Any, Optional

import boto3
import psycopg2
from psycopg2 import OperationalError, InterfaceError
from psycopg2.extras import RealDictCursor


logger = logging.getLogger()

# ── Configuration from environment (set by Terraform / SAM) ────────────────
AWS_REGION       = os.environ.get("AWS_REGION", "us-gov-west-1")
DB_SECRET_ARN    = os.environ.get("DB_SECRET_ARN", "")      # Required
DB_HOST          = os.environ.get("DB_HOST", "")            # Required
DB_PORT          = int(os.environ.get("DB_PORT", "5432"))
DB_NAME          = os.environ.get("DB_NAME", "csrmfc")
DB_CONNECT_TIMEOUT = int(os.environ.get("DB_CONNECT_TIMEOUT", "5"))

# Defense-in-depth role check for AU-9 enforcement.
#
# The SQL migrations create per-service roles (audit_app, poam_app, sprs_app)
# with REVOKE DELETE, TRUNCATE. If a Lambda ever gets the RDS MASTER secret
# by mistake (misconfigured SAM parameter, operator typo, stale config), the
# REVOKEs are silently bypassed and the AU-9 compliance claim is a lie.
#
# This module refuses to open a DB connection unless the connected user's
# role name is in the allowlist below. Set EXPECTED_DB_ROLE on each Lambda
# so the check is role-specific and the master credential never passes.
#
# NIST SP 800-53: AU-9 (Protection of Audit Information), AC-6 (Least
# Privilege), SC-3 (Security Function Isolation).
EXPECTED_DB_ROLE = os.environ.get("EXPECTED_DB_ROLE", "")   # e.g. "audit_app"
ALLOWED_DB_ROLES = frozenset({"audit_app", "poam_app", "sprs_app"})

# Secrets Manager endpoint. In GovCloud we must use the FIPS endpoint for
# SC-13 compliance. boto3 picks this up when we create the client.
SECRETS_ENDPOINT = f"https://secretsmanager-fips.{AWS_REGION}.amazonaws.com"


# ── Module-level caches (survive across warm invocations) ──────────────────
_cached_credentials: Optional[dict[str, Any]] = None
_cached_connection: Optional[psycopg2.extensions.connection] = None

# L-5: clean SIGTERM close for the cached connection. Lambda sends
# SIGTERM ~2s before freezing/killing the execution env. Without
# this handler, Postgres sees an abrupt disconnect — not a
# correctness issue (Postgres cleans up), but produces 'unexpected
# EOF' + 'connection reset by peer' noise in audit logs that makes
# real anomalies harder to spot (SI-4 signal/noise).
import signal

def _sigterm_close(signum, frame):  # noqa: ARG001
    global _cached_connection
    if _cached_connection is not None:
        try:
            _cached_connection.close()
        except Exception:  # noqa: BLE001
            pass
        _cached_connection = None

signal.signal(signal.SIGTERM, _sigterm_close)


class DBError(Exception):
    """Raised when DB operations fail. Never leaks internal details to clients."""
    pass


def _fetch_credentials() -> dict[str, Any]:
    """
    Fetch DB credentials from Secrets Manager. Cached at module scope.

    The secret is expected to be a JSON blob like:
        {"engine": "postgres", "host": "...", "port": 5432, "dbname": "...",
         "username": "...", "password": "..."}
    Only username/password are read here (host/port/dbname come from env);
    the other keys are required by the Secrets Manager rotation function.
    """
    global _cached_credentials
    if _cached_credentials is not None:
        return _cached_credentials

    if not DB_SECRET_ARN:
        raise DBError("DB_SECRET_ARN not configured")

    try:
        client = boto3.client(
            "secretsmanager",
            region_name=AWS_REGION,
            endpoint_url=SECRETS_ENDPOINT,
        )
        resp = client.get_secret_value(SecretId=DB_SECRET_ARN)
        secret = json.loads(resp["SecretString"])
        _cached_credentials = {
            "username": secret["username"],
            "password": secret["password"],
        }
        return _cached_credentials
    except Exception as e:
        logger.error("Failed to fetch DB credentials: %s", type(e).__name__)
        raise DBError("Credential fetch failed")


def _invalidate_credentials() -> None:
    """Drop the module-scope credential cache so the next fetch hits Secrets Manager."""
    global _cached_credentials
    _cached_credentials = None


# Postgres SQLSTATE 28P01 = invalid_password; 28000 = invalid_authorization_specification.
_AUTH_FAILURE_SQLSTATES = frozenset({"28P01", "28000"})


def _is_auth_failure(e: Exception) -> bool:
    """True if a connect error is a login (credential) failure, not network/timeout."""
    if getattr(e, "pgcode", None) in _AUTH_FAILURE_SQLSTATES:
        return True
    # libpq connect errors usually carry no pgcode; match the server message.
    return "password authentication failed" in str(e).lower()


def _connect(creds: dict[str, Any]) -> psycopg2.extensions.connection:
    return psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=creds["username"],
        password=creds["password"],
        sslmode="require",                  # SC-8 - TLS enforced
        connect_timeout=DB_CONNECT_TIMEOUT,
        cursor_factory=RealDictCursor,
    )


def _open_connection() -> psycopg2.extensions.connection:
    """
    Open a fresh connection to RDS with TLS required.

    Credential rotation (IA-5): Secrets Manager rotates the app secrets every
    30 days. A warm container still holds the pre-rotation password in
    _cached_credentials, so its next new connection fails authentication.
    On a login failure ONLY, drop the cache, re-fetch the secret, and retry
    EXACTLY ONCE. If the retry also fails, raise: persistent auth failures
    must stay visible to operations. Network/timeout errors are not retried.

    Log markers (SI-4 / AU-6; use as CloudWatch metric-filter patterns):
      DB_AUTH_RETRY            - login failed with cached creds; re-fetching once
      DB_AUTH_RETRY_RECOVERED  - retry succeeded (transient, e.g. rotation window)
      DB_AUTH_RETRY_FAILED     - retry also failed (real auth failure; investigate)
    """
    if not DB_HOST:
        raise DBError("DB_HOST not configured")

    creds = _fetch_credentials()
    try:
        conn = _connect(creds)
    except OperationalError as e:
        if not _is_auth_failure(e):
            logger.error("DB connection failed: %s", type(e).__name__)
            raise DBError("Database unavailable")

        logger.warning(
            "DB_AUTH_RETRY: login failed with cached credentials; clearing "
            "cache and re-fetching secret once (expected during Secrets "
            "Manager rotation)"
        )
        _invalidate_credentials()
        creds = _fetch_credentials()
        try:
            conn = _connect(creds)
        except OperationalError as e2:
            _invalidate_credentials()
            logger.error(
                "DB_AUTH_RETRY_FAILED: login failed again after re-fetching "
                "the secret (%s, auth_failure=%s); not retrying",
                type(e2).__name__, _is_auth_failure(e2),
            )
            raise DBError("Database unavailable")
        logger.warning(
            "DB_AUTH_RETRY_RECOVERED: login succeeded with re-fetched "
            "credentials (transient; consistent with a credential rotation)"
        )

    conn.autocommit = False

    # Defense-in-depth role check — see AU-9 note at top of file.
    # Rejects a connection whose current_user is not an app-scoped role.
    # Rejects a connection whose role doesn't match EXPECTED_DB_ROLE when
    # set (per-Lambda strict mode).
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT current_user AS u")
            actual_role = cur.fetchone()["u"]
    except Exception:
        conn.close()
        logger.error("DB role verification failed to execute")
        raise DBError("Database unavailable")

    if actual_role not in ALLOWED_DB_ROLES:
        conn.close()
        # Log the role name but not host/creds; the Lambda env is auditable
        # by its CloudFormation stack if an operator needs to investigate.
        logger.error(
            "DB role forbidden: connected as %r; allowed roles are %r. "
            "Refusing to serve. Check DB_SECRET_ARN points at an app-scoped "
            "role secret, not the RDS master.",
            actual_role, sorted(ALLOWED_DB_ROLES),
        )
        raise DBError("Database role not authorized")

    if EXPECTED_DB_ROLE and actual_role != EXPECTED_DB_ROLE:
        conn.close()
        logger.error(
            "DB role mismatch: connected as %r, expected %r. "
            "Lambda env var EXPECTED_DB_ROLE must match the secret's user.",
            actual_role, EXPECTED_DB_ROLE,
        )
        raise DBError("Database role mismatch")

    # One-time cold-start log so operators see which role actually connected.
    # Subsequent warm invocations reuse this connection (see get_connection).
    logger.info("DB connection opened as role %r (AU-9/AC-6 check passed)", actual_role)
    return conn


def _is_alive(conn: psycopg2.extensions.connection) -> bool:
    """Ping the connection to confirm it's still usable (handles idle timeouts)."""
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
        return True
    except (OperationalError, InterfaceError):
        return False


def get_connection() -> psycopg2.extensions.connection:
    """
    Return a usable connection, reusing the cached one when possible.

    Usage:
        conn = get_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT ... WHERE id = %s", (id,))
            row = cur.fetchone()
        conn.commit()           # or conn.rollback() in except
    """
    global _cached_connection

    if _cached_connection is not None and _is_alive(_cached_connection):
        return _cached_connection

    # Either no cached conn or it died; open a fresh one
    if _cached_connection is not None:
        try:
            _cached_connection.close()
        except Exception:
            pass

    _cached_connection = _open_connection()
    return _cached_connection


def execute(sql: str, params: Optional[tuple] = None) -> int:
    """
    Execute a write (INSERT/UPDATE/DELETE), commit, and return rowcount.

    Raises DBError on any failure — caller should return a 500 response.
    """
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            rowcount = cur.rowcount
        conn.commit()
        return rowcount
    except Exception as e:
        conn.rollback()
        logger.error("DB execute failed: %s", type(e).__name__)
        raise DBError("Write failed")


def fetch_one(sql: str, params: Optional[tuple] = None) -> Optional[dict[str, Any]]:
    """Run a SELECT and return the first row as a dict, or None."""
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            row = cur.fetchone()
        return dict(row) if row else None
    except Exception as e:
        logger.error("DB fetch_one failed: %s", type(e).__name__)
        raise DBError("Query failed")


def fetch_all(sql: str, params: Optional[tuple] = None) -> list[dict[str, Any]]:
    """Run a SELECT and return all rows as a list of dicts."""
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            rows = cur.fetchall()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error("DB fetch_all failed: %s", type(e).__name__)
        raise DBError("Query failed")


def insert_returning(sql: str, params: Optional[tuple] = None) -> Optional[dict[str, Any]]:
    """
    Run an INSERT ... RETURNING ..., commit, and return the returned row.

    Separate from execute() because INSERT RETURNING needs fetchone() BEFORE
    the commit, which the generic execute() path doesn't support.
    """
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            row = cur.fetchone()
        conn.commit()
        return dict(row) if row else None
    except Exception as e:
        conn.rollback()
        logger.error("DB insert_returning failed: %s", type(e).__name__)
        raise DBError("Write failed")


def execute_transaction(fn):
    """
    Run a callable inside a single DB transaction with the connection passed
    as its only argument. Commits on success, rolls back on any exception.

    Use when you need multiple statements to share a transaction (e.g. the
    audit-logs hash chain: advisory lock + SELECT last hash + INSERT with
    the new hash). All three must be in one transaction so another writer
    for the same org can't interleave.

    The callable receives the raw psycopg2 connection and MUST NOT call
    commit() or rollback() itself — the wrapper handles both.

    Usage:
        def do_write(conn):
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (org_key,))
                cur.execute("SELECT entry_hash FROM audit_log ...")
                last = cur.fetchone()
                cur.execute("INSERT INTO audit_log ... RETURNING id", (...))
                return cur.fetchone()
        new_row = db.execute_transaction(do_write)
    """
    conn = get_connection()
    try:
        result = fn(conn)
        conn.commit()
        return result
    except DBError:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        logger.error("Transaction failed: %s", type(e).__name__)
        raise DBError("Transaction failed")
