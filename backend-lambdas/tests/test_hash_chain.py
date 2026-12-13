"""
Tests for backend-lambdas/_shared/hash_chain.py — C-4 audit tamper detection.

API notes (verified against the module):
  - canonical_entry_json() returns BYTES, not str
  - Only fields in HASHED_FIELDS participate; others are ignored
    (org_id, actor_id, actor_role, action, target_id, target_type,
     ip_address, user_agent, session_id, nonce, request_ts, details)
  - hmac.compare_digest is imported INSIDE verify_row, not at module scope
"""
import pytest

import hash_chain as hc


# ─────────────────────────────────────────────────────────────────────
# Canonical JSON
# ─────────────────────────────────────────────────────────────────────


class TestCanonical:
    def test_returns_bytes(self):
        s = hc.canonical_entry_json({"action": "login"})
        assert isinstance(s, bytes)

    def test_dict_key_order_deterministic(self):
        # Keys are sorted — use fields that ARE in HASHED_FIELDS
        a = hc.canonical_entry_json({"action": "x", "actor_id": "y", "target_id": "z"})
        b = hc.canonical_entry_json({"target_id": "z", "actor_id": "y", "action": "x"})
        assert a == b

    def test_no_whitespace(self):
        s = hc.canonical_entry_json({"action": "x", "actor_id": "y"})
        assert b" " not in s
        assert b"\n" not in s

    def test_null_included(self):
        """Missing HASHED_FIELDS come out as JSON null."""
        s = hc.canonical_entry_json({"action": "x"})
        assert b"null" in s

    def test_extra_field_ignored(self):
        """Non-HASHED fields do not affect the output."""
        a = hc.canonical_entry_json({"action": "x"})
        b = hc.canonical_entry_json({"action": "x", "bogus_field": "noise"})
        assert a == b

    def test_naive_datetime_rejected(self):
        from datetime import datetime
        with pytest.raises(ValueError, match="naive datetime"):
            hc.canonical_entry_json({"request_ts": datetime.now()})

    def test_aware_datetime_accepted(self):
        from datetime import datetime, timezone
        s = hc.canonical_entry_json({"request_ts": datetime.now(timezone.utc)})
        assert b"+00:00" in s


# ─────────────────────────────────────────────────────────────────────
# Genesis hash
# ─────────────────────────────────────────────────────────────────────


class TestGenesis:
    def test_genesis_deterministic_per_org(self):
        assert hc.genesis_hash("org-123") == hc.genesis_hash("org-123")

    def test_genesis_differs_between_orgs(self):
        assert hc.genesis_hash("org-a") != hc.genesis_hash("org-b")

    def test_genesis_is_sha256_hex(self):
        g = hc.genesis_hash("x")
        assert len(g) == 64
        assert all(c in "0123456789abcdef" for c in g)

    def test_missing_org_raises(self):
        with pytest.raises(ValueError, match="org_id required"):
            hc.genesis_hash("")

    def test_none_org_raises(self):
        with pytest.raises(ValueError):
            hc.genesis_hash(None)


# ─────────────────────────────────────────────────────────────────────
# Hash chaining
# ─────────────────────────────────────────────────────────────────────


class TestChain:
    def test_row_hash_depends_on_prev(self):
        entry = {"action": "login", "actor_id": "alice"}
        prev_a = "a" * 64
        prev_b = "b" * 64
        assert hc.compute_row_hash(prev_a, entry) != hc.compute_row_hash(prev_b, entry)

    def test_row_hash_deterministic(self):
        entry = {"action": "login", "actor_id": "alice"}
        prev = "0" * 64
        assert hc.compute_row_hash(prev, entry) == hc.compute_row_hash(prev, entry)

    def test_entry_change_changes_hash(self):
        """Use fields that are in HASHED_FIELDS so the change is observable."""
        prev = "0" * 64
        h_a = hc.compute_row_hash(prev, {"action": "login", "actor_id": "alice"})
        h_b = hc.compute_row_hash(prev, {"action": "login", "actor_id": "bob"})
        assert h_a != h_b

    def test_short_prev_rejected(self):
        with pytest.raises(ValueError, match="64 hex chars"):
            hc.compute_row_hash("short", {"action": "x"})

    def test_non_hex_prev_rejected(self):
        with pytest.raises(ValueError, match="hex"):
            hc.compute_row_hash("z" * 64, {"action": "x"})

    def test_empty_prev_rejected(self):
        with pytest.raises(ValueError, match="previous_hash required"):
            hc.compute_row_hash("", {"action": "x"})


# ─────────────────────────────────────────────────────────────────────
# Verify + tamper detection
# ─────────────────────────────────────────────────────────────────────


class TestVerify:
    def test_verify_intact_row(self):
        entry = {"action": "login", "actor_id": "alice"}
        prev = hc.genesis_hash("org-1")
        h = hc.compute_row_hash(prev, entry)
        assert hc.verify_row(prev, entry, h) is True

    def test_verify_tampered_field_rejected(self):
        entry = {"action": "login", "actor_id": "alice"}
        prev = hc.genesis_hash("org-1")
        h = hc.compute_row_hash(prev, entry)
        tampered = {"action": "login", "actor_id": "mallory"}
        assert hc.verify_row(prev, tampered, h) is False

    def test_verify_wrong_prev_rejected(self):
        entry = {"action": "login", "actor_id": "alice"}
        prev = hc.genesis_hash("org-1")
        h = hc.compute_row_hash(prev, entry)
        assert hc.verify_row(hc.genesis_hash("org-2"), entry, h) is False

    def test_verify_wrong_hash_rejected(self):
        entry = {"action": "login", "actor_id": "alice"}
        prev = hc.genesis_hash("org-1")
        assert hc.verify_row(prev, entry, "f" * 64) is False


class TestChainCascade:
    def test_tamper_at_row_n_breaks_row_n_plus_1(self):
        """A write at row N makes N+1's stored chain hash provably stale."""
        org = "org-1"
        entries = [
            {"action": "a", "actor_id": "x"},
            {"action": "b", "actor_id": "y"},
            {"action": "c", "actor_id": "z"},
        ]
        prev = hc.genesis_hash(org)
        hashes = []
        for e in entries:
            prev = hc.compute_row_hash(prev, e)
            hashes.append(prev)

        tampered = dict(entries[1], actor_id="mallory")
        assert hc.verify_row(hashes[0], tampered, hashes[1]) is False

        # Recomputed row 1 hash also won't match the row 2 prev, so an
        # attacker can't silently patch just one row without rewriting
        # every subsequent entry_hash in the chain.
        new_row1_hash = hc.compute_row_hash(hashes[0], tampered)
        assert new_row1_hash != hashes[1]


# ─────────────────────────────────────────────────────────────────────
# Timing-safe compare is used
# ─────────────────────────────────────────────────────────────────────


class TestTimingSafe:
    def test_verify_calls_hmac_compare_digest(self, monkeypatch):
        """hmac.compare_digest is imported INSIDE verify_row; patch via sys.modules."""
        import hmac as _real_hmac
        called = {"n": 0}
        original = _real_hmac.compare_digest

        def counting(a, b):
            called["n"] += 1
            return original(a, b)

        monkeypatch.setattr(_real_hmac, "compare_digest", counting)

        entry = {"action": "x"}
        prev = hc.genesis_hash("org")
        h = hc.compute_row_hash(prev, entry)
        hc.verify_row(prev, entry, h)
        assert called["n"] >= 1
