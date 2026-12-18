"""
Tests for backend-lambdas/secrets-rotation/handler.py.

Unit tests use an in-memory Secrets Manager fake and a fake psycopg
connection. Integration tests (marker `integration`) start a throwaway
PostgreSQL server (initdb + pg_ctl, log_statement=all) and drive the full
createSecret -> setSecret -> testSecret -> finishSecret flow against it,
then grep the server log to prove the plaintext password never reached it.

Integration tests need PostgreSQL server binaries: PG_BIN, or
/usr/lib/postgresql/*/bin (preinstalled on GitHub ubuntu runners), or
`postgres` on PATH. With REQUIRE_PG_INTEGRATION=1 (set in CI) a missing
server is a failure, not a skip.
"""
import glob
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import pytest

import importlib.util

# Load under a unique module name: other Lambdas also ship a top-level
# `handler` module and conftest puts their dirs on sys.path.
_spec = importlib.util.spec_from_file_location(
    "secrets_rotation_handler",
    Path(__file__).resolve().parent.parent / "secrets-rotation" / "handler.py")
rot = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rot)


# Test-only fixture values, assembled at runtime so secret scanners don't
# mistake literals for real credentials.
OLD_PW = "-".join(["old", "fixture", "pw"])
NEW_PW = "-".join(["new", "fixture", "pw"])

# ── Fakes ──────────────────────────────────────────────────────────────────

class ResourceNotFoundException(Exception):
    pass


class FakeSM:
    """Minimal Secrets Manager: versions with stages, random passwords."""

    class exceptions:
        ResourceNotFoundException = ResourceNotFoundException

    def __init__(self, secret: dict, rotation_enabled=True, new_password=NEW_PW,
                 name=None, tags="provisioned"):
        self.versions = {"v-current": {"stages": {"AWSCURRENT"}, "value": json.dumps(secret)}}
        self.rotation_enabled = rotation_enabled
        self.new_password = new_password
        role = secret.get("username", "audit_app")
        self.name = name or f"bis3-defense/dev/rds/{role}"
        if tags == "provisioned":
            tags = {"DbRoleProvisioned": "true", "DbRoleName": role,
                    "DbRoleProvisionedAt": "2026-12-20T15:00:00Z"}
        self.tags = tags or {}
        self.stage_updates = []

    def describe_secret(self, SecretId):
        return {"Name": self.name, "RotationEnabled": self.rotation_enabled,
                "Tags": [{"Key": k, "Value": v} for k, v in self.tags.items()],
                "VersionIdsToStages": {v: sorted(d["stages"]) for v, d in self.versions.items()}}

    def get_secret_value(self, SecretId, VersionStage=None, VersionId=None):
        for v, d in self.versions.items():
            if VersionId and v != VersionId:
                continue
            if VersionStage and VersionStage not in d["stages"]:
                continue
            if "value" not in d:
                continue
            return {"SecretString": d["value"], "VersionId": v}
        raise ResourceNotFoundException()

    def get_random_password(self, PasswordLength, ExcludeCharacters):
        assert not set(ExcludeCharacters) & set(self.new_password)
        return {"RandomPassword": self.new_password}

    def put_secret_value(self, SecretId, ClientRequestToken, SecretString, VersionStages):
        d = self.versions.setdefault(ClientRequestToken, {"stages": set()})
        d["value"] = SecretString
        d["stages"] |= set(VersionStages)

    def update_secret_version_stage(self, SecretId, VersionStage, MoveToVersionId=None,
                                    RemoveFromVersionId=None):
        self.stage_updates.append((VersionStage, MoveToVersionId, RemoveFromVersionId))
        if MoveToVersionId is None:
            self.versions[RemoveFromVersionId]["stages"].discard(VersionStage)
            return
        if RemoveFromVersionId:
            self.versions[RemoveFromVersionId]["stages"].discard(VersionStage)
            self.versions[RemoveFromVersionId]["stages"].add("AWSPREVIOUS")
        self.versions[MoveToVersionId]["stages"].add(VersionStage)
        self.versions[MoveToVersionId]["stages"].discard("AWSPENDING")

    # test helper: Secrets Manager stages a token before invoking the Lambda
    def stage_pending(self, token):
        self.versions[token] = {"stages": {"AWSPENDING"}}

    def current(self):
        return next(json.loads(d["value"]) for d in self.versions.values() if "AWSCURRENT" in d["stages"])


def _secret(**kw):
    s = {"engine": "postgres", "host": "db.internal", "port": 5432, "dbname": "csrmfc",
         "username": "audit_app", "password": OLD_PW}
    s.update(kw)
    return s


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, query, params=None):
        text = query if isinstance(query, str) else query.as_string(None)
        self.conn.statements.append(text)
        if text.startswith("ALTER ROLE") and self.conn.role_missing_on_alter:
            raise rot.errors.UndefinedObject("role does not exist")

    def fetchone(self):
        return (self.conn.user,)


class FakePGConn:
    def encrypt_password(self, passwd, user, algorithm):
        assert algorithm == b"scram-sha-256"
        return b"SCRAM-SHA-256$4096:c2FsdHNhbHQ=$U3RvcmVkS2V5:U2VydmVyS2V5"


class FakeConn:
    def __init__(self, user, role_missing_on_alter=False):
        self.user = user
        self.statements = []
        self.role_missing_on_alter = role_missing_on_alter
        self.pgconn = FakePGConn()

    def cursor(self):
        return FakeCursor(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def close(self):
        pass


@pytest.fixture
def fake_db(monkeypatch):
    """Map password -> behaviour for psycopg.connect."""
    state = {"valid": {OLD_PW}, "role_missing": False, "conns": [],
             "role_missing_on_alter": False}

    def connect(**kw):
        if state["role_missing"]:
            raise rot.psycopg.OperationalError(f'FATAL:  role "{kw["user"]}" does not exist')
        if kw["password"] not in state["valid"]:
            raise rot.psycopg.OperationalError(
                f'FATAL:  password authentication failed for user "{kw["user"]}"')
        c = FakeConn(kw["user"], state["role_missing_on_alter"])
        state["conns"].append(c)
        return c

    monkeypatch.setattr(rot.psycopg, "connect", connect)
    return state


def _run_all(sm, token):
    for step in ("createSecret", "setSecret", "testSecret", "finishSecret"):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": token, "Step": step}, None, sm=sm)


# ── Unit tests ─────────────────────────────────────────────────────────────

def test_set_secret_sends_only_scram_verifier(fake_db, caplog):
    sm = FakeSM(_secret())
    sm.stage_pending("t1")
    rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t1", "Step": "createSecret"}, None, sm=sm)
    with caplog.at_level(logging.DEBUG):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t1", "Step": "setSecret"}, None, sm=sm)
    alters = [s for c in fake_db["conns"] for s in c.statements if s.startswith("ALTER ROLE")]
    assert len(alters) == 1
    assert "SCRAM-SHA-256$" in alters[0]
    assert sm.new_password not in alters[0]          # no plaintext in SQL
    assert sm.new_password not in caplog.text        # no plaintext in logs
    assert "DB_PASSWORD_SET role=audit_app" in caplog.text


def test_full_rotation_promotes_pending(fake_db):
    sm = FakeSM(_secret())
    sm.stage_pending("t2")
    rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t2", "Step": "createSecret"}, None, sm=sm)
    rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t2", "Step": "setSecret"}, None, sm=sm)
    fake_db["valid"].add(sm.new_password)            # DB now accepts the new password
    rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t2", "Step": "testSecret"}, None, sm=sm)
    rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t2", "Step": "finishSecret"}, None, sm=sm)
    cur = sm.current()
    assert cur["password"] == sm.new_password
    assert {k: cur[k] for k in ("engine", "host", "port", "dbname", "username")} == \
           {k: _secret()[k] for k in ("engine", "host", "port", "dbname", "username")}


def _steps(sm, token, steps=("createSecret", "setSecret", "testSecret", "finishSecret")):
    for step in steps:
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": token, "Step": step}, None, sm=sm)


def test_guard_passes_with_all_three_tags(fake_db, caplog):
    sm = FakeSM(_secret())
    sm.stage_pending("g1")
    with caplog.at_level(logging.INFO):
        _steps(sm, "g1", ("createSecret",))
    assert "ROTATION_GUARD_PASSED secret=arn role=audit_app provisioned_at=2026-12-20T15:00:00Z" in caplog.text
    assert "AWSPENDING" in sm.versions["g1"]["stages"] and "value" in sm.versions["g1"]


@pytest.mark.parametrize("tags,label", [
    ({}, "no tags"),
    ({"DbRoleName": "audit_app", "DbRoleProvisionedAt": "x"}, "DbRoleProvisioned missing"),
    ({"DbRoleProvisioned": "false", "DbRoleName": "audit_app"}, "DbRoleProvisioned=false"),
    ({"DbRoleProvisioned": "true"}, "DbRoleName missing"),
    ({"DbRoleProvisioned": "true", "DbRoleName": "poam_app"}, "DbRoleName mismatch"),
])
def test_guard_skips_and_exits_zero(fake_db, caplog, tags, label):
    sm = FakeSM(_secret(), tags=tags)
    sm.stage_pending("g2")
    with caplog.at_level(logging.INFO):
        _steps(sm, "g2")                                  # must not raise
    assert caplog.text.count("ROTATION_GUARD_SKIPPED_MISSING_TAG secret=arn expected_role=audit_app") == 4, label
    assert "ROTATION_GUARD_PASSED" not in caplog.text
    assert fake_db["conns"] == []                         # never touched the DB
    assert "value" not in sm.versions["g2"]               # no pending password created
    assert "AWSPENDING" not in sm.versions["g2"]["stages"]  # label cleared by finishSecret
    assert sm.current()["password"] == OLD_PW


def test_guard_skip_logs_actual_tag_state(fake_db, caplog):
    sm = FakeSM(_secret(), tags={"DbRoleProvisioned": "false", "DbRoleName": "audit_app"})
    sm.stage_pending("g3")
    with caplog.at_level(logging.INFO):
        _steps(sm, "g3", ("createSecret",))
    assert '"DbRoleName": "audit_app"' in caplog.text and '"DbRoleProvisioned": "false"' in caplog.text


def test_login_failure_on_tagged_secret_still_raises(fake_db):
    # Tagged as provisioned, but no credential works (e.g. role missing or
    # password drift): must fail loudly, not be treated as "missing".
    sm = FakeSM(_secret(password="drifted-pw"))
    sm.stage_pending("g4")
    _steps(sm, "g4", ("createSecret",))
    with pytest.raises(ValueError, match="Unable to log in"):
        _steps(sm, "g4", ("setSecret",))


def test_guard_passed_then_alter_undefined_object_logs_role_missing(fake_db, caplog):
    sm = FakeSM(_secret())
    sm.stage_pending("t4")
    rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t4", "Step": "createSecret"}, None, sm=sm)
    fake_db["role_missing_on_alter"] = True
    with caplog.at_level(logging.INFO):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t4", "Step": "setSecret"}, None, sm=sm)
    assert "ROTATION_GUARD_PASSED" in caplog.text
    assert "DB_ROLE_MISSING role=audit_app step=setSecret" in caplog.text
    assert "DB_PASSWORD_SET" not in caplog.text


def test_wrong_credentials_raise_not_swallowed(fake_db):
    sm = FakeSM(_secret(password="not-the-db-password"))
    sm.stage_pending("t5")
    rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t5", "Step": "createSecret"}, None, sm=sm)
    with pytest.raises(ValueError, match="Unable to log in"):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t5", "Step": "setSecret"}, None, sm=sm)


def test_create_secret_is_idempotent(fake_db):
    sm = FakeSM(_secret())
    sm.stage_pending("t6")
    for _ in range(2):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t6", "Step": "createSecret"}, None, sm=sm)
    assert json.loads(sm.versions["t6"]["value"])["password"] == sm.new_password


def test_refuses_non_app_role(fake_db, caplog):
    # A master/other secret routed here: name is not an app role -> guard skips.
    sm = FakeSM(_secret(username="csrmfc_admin"))
    sm.stage_pending("t7")
    with caplog.at_level(logging.INFO):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t7", "Step": "createSecret"}, None, sm=sm)
    assert "ROTATION_GUARD_SKIPPED_MISSING_TAG secret=arn expected_role=None" in caplog.text
    # Correctly named/tagged secret whose value holds another user: refused.
    sm = FakeSM(_secret(username="csrmfc_admin"), name="bis3-defense/dev/rds/audit_app",
                tags={"DbRoleProvisioned": "true", "DbRoleName": "audit_app"})
    sm.stage_pending("t7b")
    with pytest.raises(ValueError, match="not an app role"):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t7b", "Step": "createSecret"}, None, sm=sm)


def test_refuses_secret_without_rotation_fields(fake_db):
    s = _secret()
    del s["host"], s["engine"]
    sm = FakeSM(s)
    sm.stage_pending("t8")
    with pytest.raises(KeyError, match="missing required keys"):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "t8", "Step": "createSecret"}, None, sm=sm)


def test_rotation_disabled_and_bad_token_raise(fake_db):
    sm = FakeSM(_secret(), rotation_enabled=False)
    with pytest.raises(ValueError, match="not enabled"):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "x", "Step": "createSecret"}, None, sm=sm)
    sm = FakeSM(_secret())
    with pytest.raises(ValueError, match="no stage"):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "unknown", "Step": "createSecret"}, None, sm=sm)


def test_scram_verifier_rejects_non_scram(fake_db):
    class Weird:
        class pgconn:
            @staticmethod
            def encrypt_password(p, u, a):
                return b"md5abcdef"
    with pytest.raises(ValueError, match="SCRAM"):
        rot.scram_verifier(Weird, "audit_app", "pw")


# ── Integration tests (real PostgreSQL) ────────────────────────────────────

def _pg_bin():
    cand = [os.environ.get("PG_BIN")] + sorted(glob.glob("/usr/lib/postgresql/*/bin"), reverse=True)
    for d in cand:
        if d and os.path.exists(os.path.join(d, "postgres")):
            return d
    p = shutil.which("postgres")
    return os.path.dirname(p) if p else None


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def pg_server():
    bindir = _pg_bin()
    if not bindir:
        if os.environ.get("REQUIRE_PG_INTEGRATION") == "1":
            pytest.fail("PostgreSQL server binaries not found but REQUIRE_PG_INTEGRATION=1")
        pytest.skip("PostgreSQL server binaries not available")
    tmp = tempfile.mkdtemp(prefix="rotpg-")
    data, sock, log = os.path.join(tmp, "data"), os.path.join(tmp, "sock"), os.path.join(tmp, "pg.log")
    os.mkdir(sock)
    pwfile = os.path.join(tmp, "pw")
    Path(pwfile).write_text("superpw\n")
    subprocess.run([os.path.join(bindir, "initdb"), "-D", data, "-U", "postgres", "-A", "scram-sha-256",
                    "--pwfile", pwfile, "-E", "UTF8"], check=True, capture_output=True)
    port = _free_port()
    opts = (f"-p {port} -k {sock} -c listen_addresses=127.0.0.1 -c log_statement=all "
            f"-c password_encryption=scram-sha-256")
    subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-l", log, "-o", opts, "-w", "start"],
                   check=True, capture_output=True)
    info = {"port": port, "log": log, "bindir": bindir, "data": data}
    try:
        yield info
    finally:
        subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-m", "immediate", "stop"],
                       capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


def _super(pg):
    return rot.psycopg.connect(host="127.0.0.1", port=pg["port"], user="postgres",
                               password="superpw", dbname="postgres", autocommit=True)


@pytest.mark.integration
def test_integration_rotation_scram_no_plaintext_in_server_log(pg_server, monkeypatch):
    monkeypatch.setattr(rot, "DB_SSLMODE", "disable")
    with _super(pg_server) as c:
        c.execute("DROP ROLE IF EXISTS audit_app")
        c.execute("CREATE ROLE audit_app LOGIN PASSWORD 'Init1al-Pw-zz'")
    new_pw = "Plaintext-Canary-" + uuid.uuid4().hex[:12]
    sm = FakeSM(_secret(host="127.0.0.1", port=pg_server["port"], dbname="postgres",
                        password="Init1al-Pw-zz"), new_password=new_pw)
    sm.stage_pending("it1")
    _run_all(sm, "it1")

    # The new password works, the old one does not.
    rot.psycopg.connect(host="127.0.0.1", port=pg_server["port"], user="audit_app",
                        password=new_pw, dbname="postgres").close()
    with pytest.raises(rot.psycopg.OperationalError):
        rot.psycopg.connect(host="127.0.0.1", port=pg_server["port"], user="audit_app",
                            password="Init1al-Pw-zz", dbname="postgres")
    # Stored as SCRAM verifier.
    with _super(pg_server) as c:
        stored = c.execute("SELECT rolpassword FROM pg_authid WHERE rolname='audit_app'").fetchone()[0]
    assert stored.startswith("SCRAM-SHA-256$")

    # Negative leak test: log_statement=all logged the ALTER ROLE, but only
    # the verifier, never the plaintext.
    time.sleep(0.5)
    log = Path(pg_server["log"]).read_text()
    assert "ALTER ROLE" in log and "SCRAM-SHA-256$" in log
    assert new_pw not in log


@pytest.mark.integration
def test_integration_untagged_secret_skips_and_tagged_missing_role_raises(pg_server, monkeypatch, caplog):
    monkeypatch.setattr(rot, "DB_SSLMODE", "disable")
    with _super(pg_server) as c:
        c.execute("DROP ROLE IF EXISTS poam_app")
    base = _secret(host="127.0.0.1", port=pg_server["port"], dbname="postgres",
                   username="poam_app", password="whatever-1")
    # Not provisioned: every step skips cleanly, DB untouched.
    sm = FakeSM(base, tags={})
    sm.stage_pending("it2")
    with caplog.at_level(logging.INFO):
        _run_all(sm, "it2")
    assert caplog.text.count("ROTATION_GUARD_SKIPPED_MISSING_TAG") == 4
    # Tagged as provisioned but the role is really missing: Postgres reports
    # a generic auth failure, so rotation must raise (not silently pass).
    sm = FakeSM(base)
    sm.stage_pending("it3")
    _run_all_until(sm, "it3", "createSecret")
    with pytest.raises(ValueError, match="Unable to log in"):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": "it3", "Step": "setSecret"}, None, sm=sm)


def _run_all_until(sm, token, last):
    for step in ("createSecret", "setSecret", "testSecret", "finishSecret"):
        rot.lambda_handler({"SecretId": "arn", "ClientRequestToken": token, "Step": step}, None, sm=sm)
        if step == last:
            return
