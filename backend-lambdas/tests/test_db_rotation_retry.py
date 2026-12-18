"""
Tests for _shared/db.py credential refetch-and-retry (IA-5 rotation support).

psycopg2 is not a test dependency, so a minimal fake module is injected into
sys.modules before db.py is imported. No network, no AWS.
"""
import importlib
import json
import logging
import sys
import types

import pytest


class _OperationalError(Exception):
    def __init__(self, msg="", pgcode=None):
        super().__init__(msg)
        self.pgcode = pgcode


class _InterfaceError(Exception):
    pass


class FakeCursor:
    def __init__(self, role):
        self.role = role

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        pass

    def fetchone(self):
        return {"u": self.role}


class FakeConn:
    def __init__(self, role="audit_app"):
        self.role = role
        self.autocommit = True
        self.closed = False

    def cursor(self):
        return FakeCursor(self.role)

    def close(self):
        self.closed = True


AUTH_FAIL = 'FATAL:  password authentication failed for user "audit_app"'


@pytest.fixture
def db(monkeypatch):
    fake_pg = types.ModuleType("psycopg2")
    fake_pg.OperationalError = _OperationalError
    fake_pg.InterfaceError = _InterfaceError
    fake_pg.extensions = types.SimpleNamespace(connection=FakeConn)
    fake_extras = types.ModuleType("psycopg2.extras")
    fake_extras.RealDictCursor = object
    fake_pg.extras = fake_extras
    fake_pg.connect = None  # set per test
    monkeypatch.setitem(sys.modules, "psycopg2", fake_pg)
    monkeypatch.setitem(sys.modules, "psycopg2.extras", fake_extras)

    monkeypatch.setenv("DB_SECRET_ARN", "arn:aws-us-gov:secretsmanager:us-gov-west-1:000000000000:secret:test")
    monkeypatch.setenv("DB_HOST", "db.internal")
    monkeypatch.setenv("EXPECTED_DB_ROLE", "audit_app")

    sys.modules.pop("db", None)
    mod = importlib.import_module("db")

    # Secrets Manager stub: returns successive passwords, counts calls.
    state = {"fetches": 0, "passwords": ["old-pw", "new-pw", "newer-pw"]}

    class FakeSM:
        def get_secret_value(self, SecretId):
            pw = state["passwords"][min(state["fetches"], len(state["passwords"]) - 1)]
            state["fetches"] += 1
            return {"SecretString": json.dumps({"username": "audit_app", "password": pw,
                                                "engine": "postgres", "host": "h", "port": 5432})}

    monkeypatch.setattr(mod.boto3, "client", lambda *a, **kw: FakeSM())
    mod._cached_credentials = None
    mod._cached_connection = None
    mod._test_state = state
    yield mod
    sys.modules.pop("db", None)


def _connect_script(db, outcomes):
    """outcomes: list of exceptions or FakeConn, consumed per connect call."""
    calls = []

    def connect(**kw):
        calls.append(kw["password"])
        o = outcomes[len(calls) - 1]
        if isinstance(o, Exception):
            raise o
        return o

    sys.modules["psycopg2"].connect = connect
    return calls


def test_no_retry_on_success(db):
    calls = _connect_script(db, [FakeConn()])
    conn = db._open_connection()
    assert isinstance(conn, FakeConn) and conn.autocommit is False
    assert calls == ["old-pw"]
    assert db._test_state["fetches"] == 1


def test_auth_failure_refetches_and_retries_once_then_recovers(db, caplog):
    calls = _connect_script(db, [_OperationalError(AUTH_FAIL), FakeConn()])
    with caplog.at_level(logging.INFO):
        conn = db._open_connection()
    assert isinstance(conn, FakeConn)
    assert calls == ["old-pw", "new-pw"]          # second attempt uses re-fetched secret
    assert db._test_state["fetches"] == 2
    assert db._cached_credentials["password"] == "new-pw"
    msgs = caplog.text
    assert "DB_AUTH_RETRY:" in msgs and "DB_AUTH_RETRY_RECOVERED" in msgs
    assert "DB_AUTH_RETRY_FAILED" not in msgs


def test_auth_failure_twice_raises_and_does_not_loop(db, caplog):
    calls = _connect_script(db, [_OperationalError(AUTH_FAIL), _OperationalError(AUTH_FAIL),
                                 FakeConn()])  # a third attempt must never happen
    with caplog.at_level(logging.INFO), pytest.raises(db.DBError):
        db._open_connection()
    assert calls == ["old-pw", "new-pw"]          # exactly one retry
    assert db._test_state["fetches"] == 2
    assert db._cached_credentials is None         # next invocation fetches fresh
    assert "DB_AUTH_RETRY_FAILED" in caplog.text
    assert "DB_AUTH_RETRY_RECOVERED" not in caplog.text


def test_pgcode_28P01_counts_as_auth_failure(db):
    calls = _connect_script(db, [_OperationalError("x", pgcode="28P01"), FakeConn()])
    db._open_connection()
    assert calls == ["old-pw", "new-pw"]


def test_network_error_is_not_retried(db, caplog):
    calls = _connect_script(db, [_OperationalError("could not connect to server: timeout"),
                                 FakeConn()])
    with caplog.at_level(logging.INFO), pytest.raises(db.DBError):
        db._open_connection()
    assert calls == ["old-pw"]
    assert db._test_state["fetches"] == 1
    assert "DB_AUTH_RETRY" not in caplog.text


def test_retry_still_enforces_role_check(db):
    # Re-fetched secret logs in, but as the wrong role: must still be refused.
    _connect_script(db, [_OperationalError(AUTH_FAIL), FakeConn(role="csrmfc_admin")])
    with pytest.raises(db.DBError):
        db._open_connection()


def test_logs_never_contain_passwords(db, caplog):
    _connect_script(db, [_OperationalError(AUTH_FAIL), _OperationalError(AUTH_FAIL)])
    with caplog.at_level(logging.DEBUG), pytest.raises(db.DBError):
        db._open_connection()
    assert "old-pw" not in caplog.text and "new-pw" not in caplog.text
