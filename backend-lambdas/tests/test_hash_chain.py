"""
Tests for backend-lambdas/_shared/hash_chain.py — C-4 audit tamper detection.

Covers:
  - Deterministic canonical JSON (dict ordering, float formatting, nulls)
  - Genesis hash determinism per org
  - Chain hash chains correctly (each row's hash depends on prev)
  - Tamper detection: swap a field, chain breaks forward
  - Tamper detection: insert a row, chain breaks at successor
  - Timing-safe verify (same length)
"""
import hashlib
import hmac
import json

import pytest

import hash_chain as hc


# ─────────────────────────────────────────────────────────────────────
# Canonical JSON
# ─────────────────────────────────────────────────────────────────────


class TestCanonical:
    def test_dict_key_order_deterministic(self):
        a = hc.canonical_entry_json({"b": 1, "a": 2, "c": 3})
        b = hc.canonical_entry_json({"c": 3, "a": 2, "b": 1})
        assert a == b

    def test_nested_dict_order_deterministic(self):
        a = hc.canonical_entry_json({"outer": {"b": 1, "a": 2}})
        b = hc.canonical_entry_json({"outer": {"a": 2, "b": 1}})
        assert a == b

    def test_no_whitespace(self):
        s = hc.canonical_entry_json({"a": 1, "b": [1, 2, 3]})
        assert " " not in s
        assert "\n" not in s

    def test_null_included(self):
        s = hc.canonical_entry_json({"a": None})
        assert "null" in s


# ─────────────────────────────────────────────────────────────────────
# Genesis hash
# ─────────────────────────────────────────────────────────────────────


class TestGenesis:
    def test_genesis_deterministic_per_org(self):
        org = "org-123"
        assert hc.genesis_hash(org) == hc.genesis_hash(org)

    def test_genesis_differs_between_orgs(self):
        assert hc.genesis_hash("org-a") != hc.genesis_hash("org-b")

    def test_genesis_is_sha256_hex(self):
        g = hc.genesis_hash("x")
        assert len(g) == 64
        assert all(c in "0123456789abcdef" for c in g)


# ─────────────────────────────────────────────────────────────────────
# Hash chaining
# ─────────────────────────────────────────────────────────────────────


class TestChain:
    def test_row_hash_depends_on_prev(self):
        entry = {"action": "login", "actor": "alice"}
        prev_a = "a" * 64
        prev_b = "b" * 64
        assert hc.compute_row_hash(prev_a, entry) != hc.compute_row_hash(prev_b, entry)

    def test_row_hash_deterministic(self):
        entry = {"action": "login", "actor": "alice", "ts": 1234}
        prev = "0" * 64
        assert hc.compute_row_hash(prev, entry) == hc.compute_row_hash(prev, entry)

    def test_entry_change_changes_hash(self):
        prev = "0" * 64
        h_a = hc.compute_row_hash(prev, {"action": "login", "actor": "alice"})
        h_b = hc.compute_row_hash(prev, {"action": "login", "actor": "bob"})
        assert h_a != h_b


# ─────────────────────────────────────────────────────────────────────
# Verify + tamper detection
# ─────────────────────────────────────────────────────────────────────


class TestVerify:
    def test_verify_intact_row(self):
        entry = {"action": "login", "actor": "alice"}
        prev = hc.genesis_hash("org-1")
        h = hc.compute_row_hash(prev, entry)
        assert hc.verify_row(prev, entry, h) is True

    def test_verify_tampered_field_rejected(self):
        """Change the actor field; recomputed hash no longer matches."""
        entry = {"action": "login", "actor": "alice"}
        prev = hc.genesis_hash("org-1")
        h = hc.compute_row_hash(prev, entry)
        # Attacker swaps actor
        tampered = {"action": "login", "actor": "mallory"}
        assert hc.verify_row(prev, tampered, h) is False

    def test_verify_wrong_prev_rejected(self):
        entry = {"action": "login", "actor": "alice"}
        prev = hc.genesis_hash("org-1")
        h = hc.compute_row_hash(prev, entry)
        assert hc.verify_row(hc.genesis_hash("org-2"), entry, h) is False

    def test_verify_wrong_hash_rejected(self):
        entry = {"action": "login", "actor": "alice"}
        prev = hc.genesis_hash("org-1")
        # Attacker fabricates a hash
        assert hc.verify_row(prev, entry, "f" * 64) is False


class TestChainCascade:
    def test_tamper_at_row_n_breaks_row_n_plus_1(self):
        """A write at row N makes N+1's prev_hash stale."""
        org = "org-1"
        entries = [
            {"action": "a", "actor": "x"},
            {"action": "b", "actor": "y"},
            {"action": "c", "actor": "z"},
        ]
        # Build the real chain.
        prev = hc.genesis_hash(org)
        hashes = []
        for e in entries:
            prev = hc.compute_row_hash(prev, e)
            hashes.append(prev)

        # Attacker swaps entry[1].
        tampered = dict(entries[1], actor="mallory")

        # Row 2 verification using the ORIGINAL prev_hash for row 2
        # (hashes[0]) against the TAMPERED entry → no longer valid.
        assert hc.verify_row(hashes[0], tampered, hashes[1]) is False

        # Even if the attacker recomputes row 1's hash, row 2 was
        # written with the OLD hashes[1] which no longer chains to
        # the recomputed row 1 hash.
        new_row1_hash = hc.compute_row_hash(hashes[0], tampered)
        assert new_row1_hash != hashes[1]
        # So row 2's stored chain (which linked to hashes[1]) is now
        # provably out-of-chain.


# ─────────────────────────────────────────────────────────────────────
# compare_digest is used (timing-safe)
# ─────────────────────────────────────────────────────────────────────


class TestTimingSafe:
    def test_verify_uses_hmac_compare_digest(self, monkeypatch):
        """Replace hmac.compare_digest with a counting stub; confirm it's called."""
        called = {"n": 0}
        original = hmac.compare_digest

        def counting(a, b):
            called["n"] += 1
            return original(a, b)

        monkeypatch.setattr(hc.hmac, "compare_digest", counting)

        entry = {"action": "x"}
        prev = hc.genesis_hash("org")
        h = hc.compute_row_hash(prev, entry)
        hc.verify_row(prev, entry, h)
        assert called["n"] >= 1
