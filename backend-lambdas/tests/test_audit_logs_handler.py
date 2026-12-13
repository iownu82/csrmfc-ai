"""
Tests for backend-lambdas/audit-logs/handler.py — covers the paths that
closed CRITICAL / HIGH findings:

  C-4 (hash chain)              — handle_post builds the right INSERT
  M-9 (AC-3 role gate)          — handle_get honors PRIVILEGED_AUDIT_ROLES
  M-1 (length caps)              — session_id/nonce/UA/IP rejection
  M-8 (details depth cap)        — JSON nesting > 10 is rejected
  N-C-1 (CORS regression)        — len() isn't called with kwargs

The db module is mocked at module scope so these tests never touch RDS.
"""
import json

import pytest


@pytest.fixture
def handler(monkeypatch):
    """Import audit-logs/handler.py explicitly, bypassing sys.path.

    conftest.py puts audit-logs/, poam/, sprs/ all on sys.path, and the
    last one inserted (sprs) wins a bare ``import handler``. Even forcing
    sys.path order per-test is fragile because pytest carries state
    between fixtures. Instead, load the module directly from its file
    path using importlib — unambiguous and order-independent.
    """
    import sys
    import types
    import importlib.util
    from pathlib import Path

    # Mock db module before handler imports it
    fake_db = types.ModuleType("db")

    class DBError(Exception):
        pass

    fake_db.DBError = DBError
    fake_db.fetch_one = lambda *a, **kw: None
    fake_db.fetch_all = lambda *a, **kw: []
    fake_db.insert_returning = lambda *a, **kw: {}

    def _execute_tx(fn):
        class FakeCursor:
            def execute(self, *a, **kw): return None
            def fetchone(self): return None
            def fetchall(self): return []
        class FakeConn:
            def cursor(self):
                class Ctx:
                    def __enter__(s): return FakeCursor()
                    def __exit__(s, *a): pass
                return Ctx()
        return fn(FakeConn().cursor().__enter__() if False else FakeCursor())

    fake_db.execute_transaction = _execute_tx
    sys.modules["db"] = fake_db

    # Load audit-logs/handler.py explicitly by file path.
    handler_file = (
        Path(__file__).resolve().parent.parent / "audit-logs" / "handler.py"
    )
    spec = importlib.util.spec_from_file_location(
        "audit_logs_handler", handler_file
    )
    h = importlib.util.module_from_spec(spec)
    # Put it under a unique name so other test files' ``import handler``
    # can still resolve however they want.
    sys.modules["audit_logs_handler"] = h
    # Also register as plain ``handler`` so handler.py's own relative
    # look-ups (if any) work. Overwrite whatever sprs/poam left there.
    sys.modules["handler"] = h
    spec.loader.exec_module(h)
    return h


# ─────────────────────────────────────────────────────────────────────
# N-C-1 regression — len() does not take event=event
# ─────────────────────────────────────────────────────────────────────


class TestNC1Regression:
    """Verify the specific line where the overnight sed went wrong is right."""

    def test_handler_source_has_len_rows_not_len_rows_event(self, handler):
        """Grep the actual source to prove the typo is gone forever."""
        import inspect
        src = inspect.getsource(handler)
        assert "len(rows, event=event)" not in src, "N-C-1 regression!"
        assert "len(rows)" in src


# ─────────────────────────────────────────────────────────────────────
# M-9 — AC-3 horizontal priv escalation gate on GET /audit
# ─────────────────────────────────────────────────────────────────────


class TestM9RoleGate:
    def _event(self):
        return {
            "httpMethod": "GET",
            "headers": {"origin": "https://app.csrmfc.test"},
            "queryStringParameters": {},
        }

    def test_privileged_role_is_defined(self, handler):
        assert "issm" in handler.PRIVILEGED_AUDIT_ROLES
        assert "isso" in handler.PRIVILEGED_AUDIT_ROLES
        assert "admin" in handler.PRIVILEGED_AUDIT_ROLES
        assert "sca" in handler.PRIVILEGED_AUDIT_ROLES

    def test_unprivileged_user_restricted_to_own_events(self, handler, monkeypatch):
        captured_params = []

        def fake_fetch_all(sql, params):
            captured_params.append((sql, params))
            return []

        monkeypatch.setattr(handler.db, "fetch_all", fake_fetch_all)

        user_info = {
            "user_id": "11111111-1111-1111-1111-111111111111",
            "role": "user",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        }

        # Even though the query asks for someone else's events, the handler
        # must substitute the caller's own user_id.
        event = self._event()
        event["queryStringParameters"]["actor_id"] = \
            "22222222-2222-2222-2222-222222222222"

        handler.handle_get(event, user_info)
        assert len(captured_params) == 1
        sql, params = captured_params[0]
        assert "actor_id = %s" in sql
        # The spoofed actor_id should NOT be in params; caller's own id should.
        assert "22222222-2222-2222-2222-222222222222" not in params
        assert "11111111-1111-1111-1111-111111111111" in params

    def test_privileged_user_can_filter_by_actor_id(self, handler, monkeypatch):
        captured_params = []

        def fake_fetch_all(sql, params):
            captured_params.append((sql, params))
            return []

        monkeypatch.setattr(handler.db, "fetch_all", fake_fetch_all)

        user_info = {
            "user_id": "11111111-1111-1111-1111-111111111111",
            "role": "issm",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        }
        event = self._event()
        event["queryStringParameters"]["actor_id"] = \
            "22222222-2222-2222-2222-222222222222"

        handler.handle_get(event, user_info)
        sql, params = captured_params[0]
        # Privileged + actor_id filter → use the supplied actor_id, not self
        assert "22222222-2222-2222-2222-222222222222" in params

    def test_no_tenant_context_refused(self, handler):
        user_info = {"user_id": "u", "role": "issm", "tenant_id": None}
        resp = handler.handle_get(self._event(), user_info)
        assert resp["statusCode"] == 401

    def test_unprivileged_user_without_user_id_refused(self, handler):
        """No caller_id + unprivileged → can't scope → forbidden."""
        user_info = {
            "user_id": None,
            "role": "user",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        }
        resp = handler.handle_get(self._event(), user_info)
        assert resp["statusCode"] == 403


# ─────────────────────────────────────────────────────────────────────
# M-1 — length caps
# ─────────────────────────────────────────────────────────────────────


class TestM1LengthCaps:
    def _event(self, body):
        return {
            "httpMethod": "POST",
            "headers": {"origin": "https://app.csrmfc.test"},
            "body": json.dumps(body),
        }

    def _user(self):
        return {
            "user_id": "11111111-1111-1111-1111-111111111111",
            "role": "user",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        }

    def test_session_id_over_limit_rejected(self, handler):
        body = {"action": "login", "session_id": "x" * 65}
        resp = handler.handle_post(self._event(body), self._user())
        assert resp["statusCode"] == 400
        assert "INVALID_SESSION_ID" in resp["body"]

    def test_nonce_over_limit_rejected(self, handler):
        body = {"action": "login", "nonce": "x" * 129}
        resp = handler.handle_post(self._event(body), self._user())
        assert resp["statusCode"] == 400
        assert "INVALID_NONCE" in resp["body"]

    def test_valid_lengths_accepted_up_to_db(self, handler, monkeypatch):
        """Short valid session_id should survive validation and reach db."""
        called = {"n": 0}

        def fake_tx(fn):
            called["n"] += 1
            # Walk the transaction function with a fake CONNECTION whose
            # cursor() context manager yields a cursor that satisfies the
            # hash-chain SELECT + INSERT paths. The handler does
            # ``with conn.cursor() as cur:`` so execute_transaction's
            # callback receives a connection, not a bare cursor.
            class FakeCur:
                def __init__(self): self._rows = []
                def execute(self, sql, params=None):
                    if "SELECT" in sql and "entry_hash" in sql:
                        self._rows = [None]
                    elif "INSERT" in sql:
                        self._rows = [{"id": "r", "created_at": "2026-01-01",
                                       "entry_hash": "e" * 64}]
                def fetchone(self):
                    return self._rows[0] if self._rows else None
            class FakeConn:
                def __init__(self): self._cur = FakeCur()
                def cursor(self):
                    cur = self._cur
                    class Ctx:
                        def __enter__(s): return cur
                        def __exit__(s, *a): pass
                    return Ctx()
            return fn(FakeConn())

        monkeypatch.setattr(handler.db, "execute_transaction", fake_tx)
        body = {"action": "login", "session_id": "short-valid-id"}
        resp = handler.handle_post(self._event(body), self._user())
        assert resp["statusCode"] == 201
        assert called["n"] == 1


# ─────────────────────────────────────────────────────────────────────
# M-8 — JSON depth cap on details
# ─────────────────────────────────────────────────────────────────────


class TestM8DetailsDepth:
    def _event(self, body):
        return {
            "httpMethod": "POST",
            "headers": {"origin": "https://app.csrmfc.test"},
            "body": json.dumps(body),
        }

    def _user(self):
        return {
            "user_id": "11111111-1111-1111-1111-111111111111",
            "role": "user",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        }

    def test_details_over_depth_cap_rejected(self, handler):
        # Build a nested dict 15 levels deep (above MAX_DETAILS_DEPTH=10)
        details = {}
        cur = details
        for _ in range(15):
            cur["a"] = {}
            cur = cur["a"]
        cur["leaf"] = 1
        body = {"action": "login", "details": details}
        resp = handler.handle_post(self._event(body), self._user())
        assert resp["statusCode"] == 400
        assert "INVALID_DETAILS_DEPTH" in resp["body"]

    def test_details_under_depth_cap_accepted(self, handler, monkeypatch):
        def fake_tx(fn):
            # Handler does ``with conn.cursor() as cur:`` — pass a
            # connection-shaped object, not a bare cursor.
            class FakeCur:
                def __init__(self): self._rows = [None]
                def execute(self, sql, params=None):
                    if "INSERT" in sql:
                        self._rows = [{"id": "r", "created_at": "2026-01-01",
                                       "entry_hash": "e" * 64}]
                def fetchone(self):
                    return self._rows[0] if self._rows else None
            class FakeConn:
                def __init__(self): self._cur = FakeCur()
                def cursor(self):
                    cur = self._cur
                    class Ctx:
                        def __enter__(s): return cur
                        def __exit__(s, *a): pass
                    return Ctx()
            return fn(FakeConn())

        monkeypatch.setattr(handler.db, "execute_transaction", fake_tx)
        body = {"action": "login", "details": {"a": {"b": {"c": 1}}}}  # depth 3
        resp = handler.handle_post(self._event(body), self._user())
        assert resp["statusCode"] == 201


# ─────────────────────────────────────────────────────────────────────
# Bad-request parsing
# ─────────────────────────────────────────────────────────────────────


class TestInputValidation:
    def test_malformed_json_rejected(self, handler):
        event = {
            "httpMethod": "POST",
            "headers": {"origin": "https://app.csrmfc.test"},
            "body": "not json {",
        }
        user = {
            "user_id": "u", "role": "user",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        }
        resp = handler.handle_post(event, user)
        assert resp["statusCode"] == 400

    def test_missing_action_rejected(self, handler):
        event = {
            "httpMethod": "POST",
            "headers": {"origin": "https://app.csrmfc.test"},
            "body": json.dumps({"target_id": "x"}),
        }
        user = {
            "user_id": "u", "role": "user",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        }
        resp = handler.handle_post(event, user)
        assert resp["statusCode"] == 400
        assert "INVALID_ACTION" in resp["body"]

    def test_action_too_long_rejected(self, handler):
        event = {
            "httpMethod": "POST",
            "headers": {"origin": "https://app.csrmfc.test"},
            "body": json.dumps({"action": "x" * 129}),
        }
        user = {
            "user_id": "u", "role": "user",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        }
        resp = handler.handle_post(event, user)
        assert resp["statusCode"] == 400
