"""
Tests for backend-lambdas/db-migrate/handler.py (Phase A migration Lambda).

Unit tests cover the pure helpers against the REAL migration files.
Integration tests (marker `integration`, shared `pg_server` fixture from
conftest.py) apply 001-005 to a throwaway PostgreSQL, provision the three
app roles with SCRAM verifiers, tag the secrets, and grep the server log
(log_statement=all) to prove no plaintext password reached it.
"""
import datetime as dt
import importlib.util
import json
import logging
import uuid
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "db_migrate_handler", Path(__file__).resolve().parent.parent / "db-migrate" / "handler.py")
mig = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mig)

REAL_MIGRATIONS = Path(__file__).resolve().parent.parent / "_shared" / "migrations"


# ── Unit: pure helpers ─────────────────────────────────────────────────────

def test_lists_real_migrations_in_order():
    versions = [v for v, _ in mig.list_migrations(str(REAL_MIGRATIONS))]
    assert versions == ["001_audit_logs", "002_poam", "003_sprs",
                        "004_audit_log_hash_chain", "005_poam_sequence_defender"]


@pytest.mark.parametrize("name", [p.name for p in sorted(REAL_MIGRATIONS.glob("*.sql"))])
def test_strip_outer_transaction_on_real_files(name):
    text = (REAL_MIGRATIONS / name).read_text()
    body = mig.strip_outer_transaction(text)
    assert not any(l.strip().upper() in ("BEGIN;", "COMMIT;") for l in body.splitlines())
    # Exactly the two outer lines removed; inner plpgsql BEGIN (no ;) kept.
    expected = [l for l in text.split("\n") if l.strip().upper() not in ("BEGIN;", "COMMIT;")]
    assert body.split("\n") == expected
    assert sum(1 for l in body.split("\n") if l.strip().upper() == "BEGIN") == \
        sum(1 for l in text.split("\n") if l.strip().upper() == "BEGIN")


@pytest.mark.parametrize("text", [
    "CREATE TABLE x();",                                # no BEGIN/COMMIT
    "BEGIN;\nCOMMIT;\nBEGIN;\nCOMMIT;",                 # two transactions
    "COMMIT;\nCREATE TABLE x();\nBEGIN;",               # reversed
])
def test_strip_outer_transaction_rejects_malformed(text):
    with pytest.raises(mig.MigrationError):
        mig.strip_outer_transaction(text)


def test_provisioned_tags_exact_shape():
    tags = mig.provisioned_tags("poam_app", dt.datetime(2026, 12, 20, 15, 4, 5, tzinfo=dt.timezone.utc))
    assert tags == [{"Key": "DbRoleProvisioned", "Value": "true"},
                    {"Key": "DbRoleProvisionedAt", "Value": "2026-12-20T15:04:05Z"},
                    {"Key": "DbRoleName", "Value": "poam_app"}]


@pytest.mark.parametrize("tags,ok", [
    (mig.provisioned_tags("audit_app"), True),
    ([], False),
    ([{"Key": "DbRoleProvisioned", "Value": "false"}, {"Key": "DbRoleName", "Value": "audit_app"},
      {"Key": "DbRoleProvisionedAt", "Value": "x"}], False),
    (mig.provisioned_tags("poam_app"), False),           # wrong role
    ([{"Key": "DbRoleProvisioned", "Value": "true"}, {"Key": "DbRoleName", "Value": "audit_app"}], False),
])
def test_tags_ok(tags, ok):
    assert mig.tags_ok(tags, "audit_app") is ok


def test_duplicate_versions_rejected(tmp_path):
    (tmp_path / "001_a.sql").write_text("BEGIN;\nCOMMIT;")
    (tmp_path / "001_b.sql").write_text("BEGIN;\nCOMMIT;")
    with pytest.raises(mig.MigrationError, match="duplicate"):
        mig.list_migrations(str(tmp_path))


# ── Fake Secrets Manager (tags + values) ───────────────────────────────────

class FakeSM:
    def __init__(self, secrets: dict, fail_tag_for=()):
        self.secrets = secrets                     # arn -> dict value
        self.tags = {arn: [] for arn in secrets}
        self.fail_tag_for = set(fail_tag_for)
        self.tag_calls = []

    def get_secret_value(self, SecretId):
        return {"SecretString": json.dumps(self.secrets[SecretId])}

    def describe_secret(self, SecretId):
        return {"Name": SecretId, "Tags": list(self.tags[SecretId])}

    def tag_resource(self, SecretId, Tags):
        self.tag_calls.append((SecretId, Tags))
        if SecretId in self.fail_tag_for:
            raise RuntimeError("AccessDenied (simulated)")
        cur = {t["Key"]: t for t in self.tags[SecretId]}
        cur.update({t["Key"]: t for t in Tags})
        self.tags[SecretId] = list(cur.values())


# ── Integration (real PostgreSQL) ──────────────────────────────────────────

def _pw(role):
    return "-".join([role, "fixture", uuid.uuid4().hex[:8]])


@pytest.fixture
def env(pg_server, monkeypatch):
    import psycopg
    dbname = "csrmfc_" + uuid.uuid4().hex[:8]
    def admin():
        return psycopg.connect(host="127.0.0.1", port=pg_server["port"], user="postgres",
                               password="superpw", dbname="postgres", autocommit=True)

    with admin() as c:
        # Roles are cluster-global; each test drops its own database on
        # teardown, so leftover roles have no dependents and can be dropped.
        for r in mig.APP_ROLES:
            c.execute(f"DROP ROLE IF EXISTS {r}")
        c.execute(f'CREATE DATABASE "{dbname}"')
    secrets = {"master": {"username": "postgres", "password": "superpw"}}
    passwords = {}
    for r in mig.APP_ROLES:
        passwords[r] = _pw(r)
        secrets[f"bis3-defense/dev/rds/{r}"] = {"engine": "postgres", "username": r,
                                                "password": passwords[r]}
    monkeypatch.setattr(mig, "DB_HOST", "127.0.0.1")
    monkeypatch.setattr(mig, "DB_PORT", pg_server["port"])
    monkeypatch.setattr(mig, "DB_NAME", dbname)
    monkeypatch.setattr(mig, "DB_SSLMODE", "disable")
    monkeypatch.setattr(mig, "MASTER_SECRET_ARN", "master")
    monkeypatch.setattr(mig, "MIGRATIONS_DIR", str(REAL_MIGRATIONS))
    monkeypatch.setattr(mig, "APP_SECRET_ARNS", json.dumps(
        {r: f"bis3-defense/dev/rds/{r}" for r in mig.APP_ROLES}))
    yield {"pg": pg_server, "db": dbname, "secrets": secrets, "passwords": passwords}
    with admin() as c:
        c.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')


def _super_db(env):
    import psycopg
    return psycopg.connect(host="127.0.0.1", port=env["pg"]["port"], user="postgres",
                           password="superpw", dbname=env["db"], autocommit=True)


@pytest.mark.integration
def test_integration_full_run_applies_migrations_sets_scram_and_tags(env, caplog):
    sm = FakeSM(env["secrets"])
    with caplog.at_level(logging.INFO):
        report = mig.run(sm=sm)
    assert report["migrations"]["applied"] == [v for v, _ in mig.list_migrations(str(REAL_MIGRATIONS))]
    for r in mig.APP_ROLES:
        assert report["roles"][r] == {"role_exists": True, "password": "set", "tags": "set"}
        arn = f"bis3-defense/dev/rds/{r}"
        assert mig.tags_ok(sm.tags[arn], r)
        t = {x["Key"]: x["Value"] for x in sm.tags[arn]}
        dt.datetime.strptime(t["DbRoleProvisionedAt"], "%Y-%m-%dT%H:%M:%SZ")
        # All three tags in a single TagResource call.
        calls = [c for c in sm.tag_calls if c[0] == arn]
        assert len(calls) == 1 and {x["Key"] for x in calls[0][1]} == set(mig.TAG_KEYS)
        assert mig._can_login(r, env["passwords"][r])
    with _super_db(env) as c:
        stored = dict(c.execute("SELECT rolname, rolpassword FROM pg_authid "
                                "WHERE rolname = ANY(%s)", (list(mig.APP_ROLES),)).fetchall())
        assert all(v.startswith("SCRAM-SHA-256$") for v in stored.values())
        # Schema landed, incl. AU-9 REVOKEs.
        assert c.execute("SELECT to_regclass('public.audit_log') IS NOT NULL").fetchone()[0]
        assert c.execute("SELECT has_table_privilege('audit_app','audit_log','DELETE')").fetchone()[0] is False
        assert c.execute("SELECT has_table_privilege('audit_app','audit_log','INSERT')").fetchone()[0] is True
    # Negative leak test: no app password plaintext in the server log or our logs.
    log = Path(env["pg"]["log"]).read_text()
    assert "SCRAM-SHA-256$" in log
    for r, pw in env["passwords"].items():
        assert pw not in log, f"plaintext password for {r} reached the server log"
        assert pw not in caplog.text


@pytest.mark.integration
def test_integration_tag_failure_fails_run_and_rerun_completes(env, caplog):
    sm = FakeSM(env["secrets"], fail_tag_for={"bis3-defense/dev/rds/poam_app"})
    with pytest.raises(mig.MigrationError, match="tagging poam_app"):
        mig.run(sm=sm)
    assert mig.tags_ok(sm.tags["bis3-defense/dev/rds/audit_app"], "audit_app")
    assert not mig.tags_ok(sm.tags["bis3-defense/dev/rds/poam_app"], "poam_app")
    # Fix the cause and re-run: completes, nothing re-applied.
    sm.fail_tag_for.clear()
    report = mig.run(sm=sm)
    assert report["migrations"]["applied"] == []
    assert report["roles"]["audit_app"] == {"role_exists": True, "password": "unchanged", "tags": "present"}
    assert report["roles"]["poam_app"] == {"role_exists": True, "password": "unchanged", "tags": "set"}
    assert report["roles"]["sprs_app"]["tags"] in ("set", "present")
    for r in mig.APP_ROLES:
        assert mig.tags_ok(sm.tags[f"bis3-defense/dev/rds/{r}"], r)


@pytest.mark.integration
def test_integration_rerun_is_a_clean_noop(env):
    sm = FakeSM(env["secrets"])
    mig.run(sm=sm)
    calls_before = len(sm.tag_calls)
    stamp_before = {a: list(t) for a, t in sm.tags.items()}
    report = mig.run(sm=sm)
    assert report["migrations"]["applied"] == []
    assert len(report["migrations"]["skipped"]) == 5
    for r in mig.APP_ROLES:
        assert report["roles"][r] == {"role_exists": True, "password": "unchanged", "tags": "present"}
    assert len(sm.tag_calls) == calls_before            # no new TagResource calls
    assert sm.tags == stamp_before                      # original timestamps kept


@pytest.mark.integration
def test_integration_dry_run_writes_nothing(env):
    sm = FakeSM(env["secrets"])
    report = mig.run(dry_run=True, sm=sm)
    assert len(report["migrations"]["pending"]) == 5 and report["migrations"]["applied"] == []
    assert sm.tag_calls == []
    with _super_db(env) as c:
        assert c.execute("SELECT to_regclass('public.schema_migrations')").fetchone()[0] is None


@pytest.mark.integration
def test_integration_drift_is_a_hard_failure(env, tmp_path, monkeypatch):
    sm = FakeSM(env["secrets"])
    mig.run(sm=sm)
    for p in REAL_MIGRATIONS.glob("*.sql"):
        (tmp_path / p.name).write_text(p.read_text())
    f = tmp_path / "003_sprs.sql"
    f.write_text(f.read_text() + "\n-- edited after apply\n")
    monkeypatch.setattr(mig, "MIGRATIONS_DIR", str(tmp_path))
    with pytest.raises(mig.MigrationError, match="003_sprs changed"):
        mig.run(sm=sm)
