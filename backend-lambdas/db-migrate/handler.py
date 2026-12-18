"""
BIS3 Defense - one-shot database migration Lambda (Phase A of the
end-to-end wiring plan, docs/operations/end-to-end-wiring-plan-2026-12-17.md).

Runs inside the VPC (no bastion, no inbound path) as the RDS master user
(RDS-managed master secret). Invoked manually; never on a schedule or route.

What one invocation does (idempotent, safe to re-run):
  1. Takes a Postgres advisory lock (no concurrent runs).
  2. Applies backend-lambdas/_shared/migrations/NNN_*.sql in order. Each
     file's own top-level BEGIN;/COMMIT; are stripped and the file runs in
     ONE transaction together with its schema_migrations row (version,
     sha256), so a migration and its tracking record commit atomically.
     Already-applied versions are skipped; a changed file (sha256 drift)
     is a hard failure.
  3. For each app role (audit_app, poam_app, sprs_app):
       - the role must now exist (created by the migrations);
       - if logging in as the role with its Secrets Manager password
         already works -> unchanged; otherwise set the password from the
         secret as a client-side SCRAM-SHA-256 VERIFIER (never plaintext:
         pgaudit log=all / log_statement=ddl capture statement text), then
         prove the login works;
       - tag the secret DbRoleProvisioned=true, DbRoleProvisionedAt=<UTC>,
         DbRoleName=<role> in ONE TagResource call (skipped if already
         present and correct). A tagging failure FAILS the run; re-running
         completes it.

Event:
    {}                 -> apply
    {"dry_run": true}  -> report pending migrations / role / tag state, no writes

Log markers: MIGRATION_APPLIED, MIGRATION_SKIPPED, MIGRATION_DRIFT,
ROLE_PASSWORD_SET, ROLE_PASSWORD_UNCHANGED, ROLE_TAGGED, ROLE_TAGS_PRESENT,
MIGRATION_RUN_COMPLETE, MIGRATION_RUN_FAILED.

Federal compliance: CM-3 (tracked, checksummed schema changes), IA-5 /
IA-5(1) (SCRAM verifiers, no plaintext), AU-9 (no secrets in logs),
AC-6 (master creds only in this short-lived, manually invoked function),
SC-8 (sslmode=require), SC-13 (FIPS Secrets Manager endpoint).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Optional

import boto3
import psycopg
from psycopg import sql

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

AWS_REGION = os.environ.get("AWS_REGION", "us-gov-west-1")
SECRETS_MANAGER_ENDPOINT = os.environ.get(
    "SECRETS_MANAGER_ENDPOINT", f"https://secretsmanager-fips.{AWS_REGION}.amazonaws.com")
DB_HOST = os.environ.get("DB_HOST", "")
DB_PORT = int(os.environ.get("DB_PORT", "5432"))
DB_NAME = os.environ.get("DB_NAME", "csrmfc")
DB_SSLMODE = os.environ.get("DB_SSLMODE", "require")
MASTER_SECRET_ARN = os.environ.get("MASTER_SECRET_ARN", "")
# JSON map role -> secret ARN/name, e.g. {"audit_app": "arn:...", ...}
APP_SECRET_ARNS = os.environ.get("APP_SECRET_ARNS", "{}")
MIGRATIONS_DIR = os.environ.get(
    "MIGRATIONS_DIR", str(Path(__file__).resolve().parent / "migrations"))

APP_ROLES = ("audit_app", "poam_app", "sprs_app")
TAG_KEYS = ("DbRoleProvisioned", "DbRoleProvisionedAt", "DbRoleName")
LOCK_KEY = 0x43534D46  # "CSMF": advisory lock id for this runner
_MIGRATION_RE = re.compile(r"^(\d{3})_[a-z0-9_]+\.sql$")


class MigrationError(Exception):
    pass


# ── Pure helpers (unit-tested) ──────────────────────────────────────────────

def list_migrations(directory: str) -> list[tuple[str, Path]]:
    files = sorted(p for p in Path(directory).glob("*.sql") if _MIGRATION_RE.match(p.name))
    if not files:
        raise MigrationError(f"no migrations found in {directory}")
    versions = [p.name[:3] for p in files]
    if len(set(versions)) != len(versions):
        raise MigrationError("duplicate migration version numbers")
    return [(p.name.rsplit(".", 1)[0], p) for p in files]


def strip_outer_transaction(text: str) -> str:
    """Remove the file's own top-level BEGIN;/COMMIT; (exactly one each)."""
    lines = text.split("\n")
    begins = [i for i, l in enumerate(lines) if l.strip().upper() == "BEGIN;"]
    commits = [i for i, l in enumerate(lines) if l.strip().upper() == "COMMIT;"]
    if len(begins) != 1 or len(commits) != 1 or begins[0] > commits[0]:
        raise MigrationError("migration must contain exactly one top-level BEGIN; ... COMMIT;")
    del lines[commits[0]]
    del lines[begins[0]]
    return "\n".join(lines)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def tags_ok(tag_list: list[dict], role: str) -> bool:
    t = {x.get("Key"): x.get("Value") for x in tag_list or []}
    return t.get("DbRoleProvisioned") == "true" and t.get("DbRoleName") == role \
        and bool(t.get("DbRoleProvisionedAt"))


def provisioned_tags(role: str, now: Optional[dt.datetime] = None) -> list[dict]:
    now = now or dt.datetime.now(dt.timezone.utc)
    return [
        {"Key": "DbRoleProvisioned", "Value": "true"},
        {"Key": "DbRoleProvisionedAt", "Value": now.strftime("%Y-%m-%dT%H:%M:%SZ")},
        {"Key": "DbRoleName", "Value": role},
    ]


# ── AWS / DB plumbing ───────────────────────────────────────────────────────

def _sm_client():
    return boto3.client("secretsmanager", region_name=AWS_REGION,
                        endpoint_url=SECRETS_MANAGER_ENDPOINT)


def _secret_json(sm, arn: str) -> dict:
    return json.loads(sm.get_secret_value(SecretId=arn)["SecretString"])


def _connect(user: str, password: str, autocommit=True):
    return psycopg.connect(host=DB_HOST, port=DB_PORT, dbname=DB_NAME, user=user,
                           password=password, sslmode=DB_SSLMODE, connect_timeout=10,
                           autocommit=autocommit)


def _can_login(user: str, password: str) -> bool:
    try:
        _connect(user, password).close()
        return True
    except psycopg.OperationalError:
        return False


# ── Steps ───────────────────────────────────────────────────────────────────

def apply_migrations(conn, dry_run: bool) -> dict:
    result = {"applied": [], "skipped": [], "pending": []}
    exists = conn.execute("SELECT to_regclass('public.schema_migrations') IS NOT NULL").fetchone()[0]
    if not exists and not dry_run:
        conn.execute("""CREATE TABLE schema_migrations (
                            version     text PRIMARY KEY,
                            sha256      text NOT NULL,
                            applied_at  timestamptz NOT NULL DEFAULT now())""")
        exists = True
    done = dict(conn.execute("SELECT version, sha256 FROM schema_migrations").fetchall()) if exists else {}

    for version, path in list_migrations(MIGRATIONS_DIR):
        text = path.read_text()
        digest = sha256(text)
        if version in done:
            if done[version] != digest:
                logger.error("MIGRATION_DRIFT version=%s recorded=%s file=%s",
                             version, done[version][:12], digest[:12])
                raise MigrationError(f"{version} changed after it was applied")
            logger.info("MIGRATION_SKIPPED version=%s", version)
            result["skipped"].append(version)
            continue
        if dry_run:
            result["pending"].append(version)
            continue
        body = strip_outer_transaction(text)
        with conn.transaction():
            conn.execute(body)
            conn.execute("INSERT INTO schema_migrations (version, sha256) VALUES (%s, %s)",
                         (version, digest))
        logger.info("MIGRATION_APPLIED version=%s sha256=%s", version, digest[:12])
        result["applied"].append(version)
    return result


def provision_role(conn, sm, role: str, secret_arn: str, dry_run: bool) -> dict:
    out = {"role_exists": False, "password": None, "tags": None}
    out["role_exists"] = bool(conn.execute(
        "SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone())
    meta = sm.describe_secret(SecretId=secret_arn)
    have_tags = tags_ok(meta.get("Tags", []), role)
    if dry_run:
        out["tags"] = "present" if have_tags else "missing"
        return out
    if not out["role_exists"]:
        raise MigrationError(f"role {role} does not exist after migrations")

    secret = _secret_json(sm, secret_arn)
    if secret.get("username") != role:
        raise MigrationError(f"secret for {role} names a different username")

    if _can_login(role, secret["password"]):
        out["password"] = "unchanged"
        logger.info("ROLE_PASSWORD_UNCHANGED role=%s", role)
    else:
        v = conn.pgconn.encrypt_password(secret["password"].encode(), role.encode(), b"scram-sha-256")
        verifier = v.decode() if isinstance(v, bytes) else v
        if not verifier.startswith("SCRAM-SHA-256$"):
            raise MigrationError("libpq did not return a SCRAM-SHA-256 verifier")
        conn.execute(sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
            sql.Identifier(role), sql.Literal(verifier)))
        if not _can_login(role, secret["password"]):
            raise MigrationError(f"login as {role} still fails after setting the password")
        out["password"] = "set"
        logger.info("ROLE_PASSWORD_SET role=%s method=scram-sha-256 (verifier only)", role)

    if have_tags:
        out["tags"] = "present"
        logger.info("ROLE_TAGS_PRESENT role=%s", role)
    else:
        try:
            sm.tag_resource(SecretId=secret_arn, Tags=provisioned_tags(role))
        except Exception as e:  # noqa: BLE001 - any failure fails the run
            raise MigrationError(f"tagging {role} secret failed ({type(e).__name__})") from e
        out["tags"] = "set"
        logger.info("ROLE_TAGGED role=%s keys=%s", role, ",".join(TAG_KEYS))
    return out


def run(dry_run: bool = False, sm=None) -> dict:
    if not DB_HOST or not MASTER_SECRET_ARN:
        raise MigrationError("DB_HOST and MASTER_SECRET_ARN are required")
    app_arns = json.loads(APP_SECRET_ARNS)
    if set(app_arns) != set(APP_ROLES):
        raise MigrationError(f"APP_SECRET_ARNS must map exactly {APP_ROLES}")
    sm = sm or _sm_client()
    master = _secret_json(sm, MASTER_SECRET_ARN)

    with _connect(master["username"], master["password"]) as conn:
        conn.execute("SELECT pg_advisory_lock(%s)", (LOCK_KEY,))
        try:
            report = {"dry_run": dry_run, "migrations": apply_migrations(conn, dry_run), "roles": {}}
            for role in APP_ROLES:
                report["roles"][role] = provision_role(conn, sm, role, app_arns[role], dry_run)
        finally:
            conn.execute("SELECT pg_advisory_unlock(%s)", (LOCK_KEY,))
    return report


def lambda_handler(event: dict, context: Any) -> dict:
    dry_run = bool((event or {}).get("dry_run", False))
    try:
        report = run(dry_run=dry_run)
    except Exception as e:
        logger.error("MIGRATION_RUN_FAILED %s: %s", type(e).__name__, e)
        raise
    logger.info("MIGRATION_RUN_COMPLETE %s", json.dumps(report, sort_keys=True))
    return report
