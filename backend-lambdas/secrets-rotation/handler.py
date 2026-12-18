"""
BIS3 Defense - single-user Secrets Manager rotation for the RDS app roles
(audit_app, poam_app, sprs_app).

Replaces the AWS SAR app SecretsManagerRDSPostgreSQLRotationSingleUser with
our own code so that we can:

  1. Never send a plaintext password to Postgres. The new password is
     turned into a SCRAM-SHA-256 verifier CLIENT-SIDE (libpq
     PQencryptPasswordConn via psycopg's pgconn.encrypt_password), and only
     that verifier goes into ALTER ROLE. With pgaudit.log=all and
     log_statement=ddl on the server, the statement text lands in
     CloudWatch, so a plaintext ALTER ROLE ... PASSWORD would leak it.
  2. Never rotate a secret whose DB role has not been provisioned. Postgres
     answers a login for a non-existent role with the same "password
     authentication failed" as a wrong password (no role enumeration), so a
     single-user rotator cannot detect a missing role by logging in.
     Instead the migration Lambda tags each secret after creating its role
     (DbRoleProvisioned=true, DbRoleProvisionedAt, DbRoleName). Every step
     first checks those tags; if absent/wrong it logs
     ROTATION_GUARD_SKIPPED_MISSING_TAG and exits 0 (and finishSecret clears
     the empty AWSPENDING label so the next scheduled rotation is not
     blocked). A login failure on a properly tagged secret still RAISES.

Standard four-step rotation contract (invoked by Secrets Manager):
    createSecret -> setSecret -> testSecret -> finishSecret

Secret JSON format (written by scripts/deploy/02-create-secrets.sh):
    {"engine": "postgres", "host": "...", "port": 5432, "dbname": "...",
     "username": "<role>", "password": "..."}

Log markers (CloudWatch metric-filter patterns, SI-4 / AU-6):
    ROTATION_GUARD_SKIPPED_MISSING_TAG  secret not tagged as provisioned; step exits 0
    ROTATION_GUARD_PASSED               tags OK; rotation proceeds
    ROTATION_STEP          step started
    DB_PASSWORD_SET        new SCRAM verifier applied to the role
    DB_ROLE_MISSING        ALTER ROLE hit UndefinedObject (role dropped
                           mid-rotation; defense in depth); step exits 0
    ROTATION_COMPLETE      AWSCURRENT moved to the new version

Federal compliance:
    IA-5  Authenticator Management   - 30-day automated rotation
    IA-5(1)                          - SCRAM-SHA-256 verifier, no plaintext on the wire/log
    AU-9  Protection of Audit Info   - no secrets written to logs
    SC-13 Cryptographic Protection   - FIPS Secrets Manager endpoint
    SC-8  Transmission               - sslmode=require to RDS
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Optional

import boto3
import psycopg
from psycopg import errors, sql

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

AWS_REGION = os.environ.get("AWS_REGION", "us-gov-west-1")
SECRETS_MANAGER_ENDPOINT = os.environ.get(
    "SECRETS_MANAGER_ENDPOINT", f"https://secretsmanager-fips.{AWS_REGION}.amazonaws.com"
)
PASSWORD_LENGTH = int(os.environ.get("PASSWORD_LENGTH", "32"))
# Exclude characters that are awkward in connection strings / shells. The
# verifier is passed as a bound literal, so this is hygiene, not safety.
EXCLUDE_CHARACTERS = os.environ.get("EXCLUDE_CHARACTERS", "/@\"'\\ `")
DB_SSLMODE = os.environ.get("DB_SSLMODE", "require")
DB_CONNECT_TIMEOUT = int(os.environ.get("DB_CONNECT_TIMEOUT", "5"))

# Only these roles may be rotated by this function (AC-6). The master
# secret is RDS-managed and must never be routed here.
ALLOWED_ROLES = frozenset({"audit_app", "poam_app", "sprs_app"})
REQUIRED_KEYS = ("engine", "host", "username", "password")


class RoleMissing(Exception):
    """The Postgres role named in the secret does not exist."""


def _sm_client():
    return boto3.client("secretsmanager", region_name=AWS_REGION,
                        endpoint_url=SECRETS_MANAGER_ENDPOINT)


# ── Entry point ─────────────────────────────────────────────────────────────

def lambda_handler(event: dict, context: Any, sm=None) -> None:
    arn = event["SecretId"]
    token = event["ClientRequestToken"]
    step = event["Step"]
    sm = sm or _sm_client()

    meta = sm.describe_secret(SecretId=arn)

    # Guard FIRST, before any version handling or DB contact.
    if not guard_passes(meta, arn):
        if step == "finishSecret":
            _clear_pending_label(sm, arn, token, meta)
        return

    if not meta.get("RotationEnabled"):
        raise ValueError("Rotation is not enabled for this secret")
    versions = meta.get("VersionIdsToStages", {})
    if token not in versions:
        raise ValueError("Secret version has no stage for rotation")
    if "AWSCURRENT" in versions[token]:
        logger.info("ROTATION_STEP %s: version already AWSCURRENT; nothing to do", step)
        return
    if "AWSPENDING" not in versions[token]:
        raise ValueError("Secret version is not AWSPENDING")

    logger.info("ROTATION_STEP %s", step)
    if step == "createSecret":
        create_secret(sm, arn, token)
    elif step == "setSecret":
        set_secret(sm, arn, token)
    elif step == "testSecret":
        test_secret(sm, arn, token)
    elif step == "finishSecret":
        finish_secret(sm, arn, token)
    else:
        raise ValueError("Invalid rotation step")


# ── Steps ───────────────────────────────────────────────────────────────────

def create_secret(sm, arn: str, token: str) -> None:
    current = _get(sm, arn, "AWSCURRENT")
    try:
        _get(sm, arn, "AWSPENDING", token)
        logger.info("createSecret: AWSPENDING already exists for this token")
        return
    except sm.exceptions.ResourceNotFoundException:
        pass
    password = sm.get_random_password(
        PasswordLength=PASSWORD_LENGTH, ExcludeCharacters=EXCLUDE_CHARACTERS,
    )["RandomPassword"]
    pending = dict(current, password=password)
    sm.put_secret_value(SecretId=arn, ClientRequestToken=token,
                        SecretString=json.dumps(pending), VersionStages=["AWSPENDING"])
    logger.info("createSecret: new AWSPENDING version stored for role %s", current["username"])


def set_secret(sm, arn: str, token: str) -> None:
    pending = _get(sm, arn, "AWSPENDING", token)
    current = _get(sm, arn, "AWSCURRENT")
    for k in ("username", "host"):
        if pending[k] != current[k]:
            raise ValueError(f"AWSPENDING {k} differs from AWSCURRENT")
    role = pending["username"]
    if role != expected_role(sm.describe_secret(SecretId=arn)):
        raise ValueError("secret username does not match the role named by the secret")

    try:
        # Already applied (e.g. a retried invocation)?
        conn = _connect(pending)
        if conn is not None:
            conn.close()
            logger.info("setSecret: AWSPENDING already valid for role %s", role)
            return

        conn = _connect(current)
        if conn is None:
            previous = _get_optional(sm, arn, "AWSPREVIOUS")
            conn = _connect(previous) if previous else None
        if conn is None:
            raise ValueError(f"Unable to log in as {role} with current or previous credentials")

        with conn:
            verifier = scram_verifier(conn, role, pending["password"])
            try:
                with conn.cursor() as cur:
                    cur.execute(sql.SQL("ALTER ROLE {} WITH PASSWORD {}").format(
                        sql.Identifier(role), sql.Literal(verifier)))
            except errors.UndefinedObject as e:
                raise RoleMissing(role) from e
        conn.close()
        logger.info("DB_PASSWORD_SET role=%s method=scram-sha-256 (verifier only)", role)
    except RoleMissing:
        _log_role_missing(role, "setSecret")


def test_secret(sm, arn: str, token: str) -> None:
    pending = _get(sm, arn, "AWSPENDING", token)
    role = pending["username"]
    conn = _connect(pending)
    if conn is None:
        raise ValueError(f"testSecret: unable to log in as {role} with AWSPENDING")
    with conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_user")
            actual = cur.fetchone()[0]
    conn.close()
    if actual != role:
        raise ValueError("testSecret: connected as an unexpected role")
    logger.info("testSecret: AWSPENDING login verified for role %s", role)


def finish_secret(sm, arn: str, token: str) -> None:
    meta = sm.describe_secret(SecretId=arn)
    current_version = None
    for version, stages in meta["VersionIdsToStages"].items():
        if "AWSCURRENT" in stages:
            if version == token:
                logger.info("finishSecret: already AWSCURRENT")
                return
            current_version = version
            break
    sm.update_secret_version_stage(SecretId=arn, VersionStage="AWSCURRENT",
                                   MoveToVersionId=token, RemoveFromVersionId=current_version)
    logger.info("ROTATION_COMPLETE AWSCURRENT moved to new version")


# ── Helpers ─────────────────────────────────────────────────────────────────

def scram_verifier(conn: "psycopg.Connection", role: str, password: str) -> str:
    """
    SCRAM-SHA-256 verifier computed client-side by libpq
    (PQencryptPasswordConn). Postgres stores a value of this form verbatim
    when it receives it in ALTER ROLE ... PASSWORD, so the plaintext never
    leaves the Lambda.
    """
    v = conn.pgconn.encrypt_password(password.encode(), role.encode(), b"scram-sha-256")
    verifier = v.decode() if isinstance(v, bytes) else v
    if not verifier.startswith("SCRAM-SHA-256$"):
        raise ValueError("libpq did not return a SCRAM-SHA-256 verifier")
    return verifier


def _connect(secret: dict) -> Optional["psycopg.Connection"]:
    """
    Connect with the given credentials. Returns None on a login failure
    (callers raise if no credential set works); re-raises anything else.
    Never logs the password or the full error text (it can echo the host).
    """
    try:
        return psycopg.connect(
            host=secret["host"],
            port=int(secret.get("port", 5432)),
            dbname=secret.get("dbname", "postgres"),
            user=secret["username"],
            password=secret["password"],
            sslmode=DB_SSLMODE,
            connect_timeout=DB_CONNECT_TIMEOUT,
            autocommit=True,
        )
    except psycopg.OperationalError as e:
        logger.info("login attempt failed for role %s (%s)", secret["username"], type(e).__name__)
        return None


def _log_role_missing(role: str, step: str) -> None:
    logger.warning(
        "DB_ROLE_MISSING role=%s step=%s: ALTER ROLE found no such role "
        "(dropped mid-rotation?). Exiting cleanly without retry.", role, step,
    )


def expected_role(meta: dict) -> Optional[str]:
    """Role this secret is for, from its name: bis3-defense/<env>/rds/<role>."""
    role = meta.get("Name", "").rsplit("/", 1)[-1]
    return role if role in ALLOWED_ROLES else None


def guard_passes(meta: dict, arn: str) -> bool:
    """Provisioned-tag guard (standing rule: no rotation before the role exists)."""
    tags = {t.get("Key"): t.get("Value") for t in meta.get("Tags", []) or []}
    state = {k: tags.get(k) for k in ("DbRoleProvisioned", "DbRoleName", "DbRoleProvisionedAt")}
    want = expected_role(meta)
    if tags.get("DbRoleProvisioned") != "true" or not tags.get("DbRoleName") \
            or want is None or tags.get("DbRoleName") != want:
        logger.warning("ROTATION_GUARD_SKIPPED_MISSING_TAG secret=%s expected_role=%s tags=%s",
                       arn, want, json.dumps(state, sort_keys=True))
        return False
    logger.info("ROTATION_GUARD_PASSED secret=%s role=%s provisioned_at=%s",
                arn, want, tags.get("DbRoleProvisionedAt"))
    return True


def _clear_pending_label(sm, arn: str, token: str, meta: dict) -> None:
    """After a guarded skip, detach AWSPENDING from the unused version."""
    stages = meta.get("VersionIdsToStages", {}).get(token, [])
    if "AWSPENDING" in stages and "AWSCURRENT" not in stages:
        sm.update_secret_version_stage(SecretId=arn, VersionStage="AWSPENDING",
                                       RemoveFromVersionId=token)
        logger.info("finishSecret: cleared unused AWSPENDING label after guard skip")


def _get(sm, arn: str, stage: str, token: Optional[str] = None) -> dict:
    kwargs = {"SecretId": arn, "VersionStage": stage}
    if token:
        kwargs["VersionId"] = token
    secret = json.loads(sm.get_secret_value(**kwargs)["SecretString"])
    missing = [k for k in REQUIRED_KEYS if k not in secret]
    if missing:
        raise KeyError(f"secret is missing required keys: {missing}")
    if secret["engine"] != "postgres":
        raise ValueError("secret engine is not postgres")
    if secret["username"] not in ALLOWED_ROLES:
        raise ValueError("secret username is not an app role this function may rotate")
    return secret


def _get_optional(sm, arn: str, stage: str) -> Optional[dict]:
    try:
        return _get(sm, arn, stage)
    except sm.exceptions.ResourceNotFoundException:
        return None
