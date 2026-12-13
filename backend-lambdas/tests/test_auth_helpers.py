"""
Tests for backend-lambdas/_shared/auth_helpers.py — L-2 shared auth boundary.
"""
import pytest

import auth_helpers as ah


# ─────────────────────────────────────────────────────────────────────
# require_tenant — fail-closed when the claim is missing or malformed.
# ─────────────────────────────────────────────────────────────────────


class TestRequireTenant:
    def test_valid_tenant_returned(self):
        info = {"tenant_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}
        assert ah.require_tenant(info) == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    def test_missing_tenant_raises(self):
        with pytest.raises(ah.TenantContextError):
            ah.require_tenant({})

    def test_none_tenant_raises(self):
        with pytest.raises(ah.TenantContextError):
            ah.require_tenant({"tenant_id": None})

    def test_empty_tenant_raises(self):
        with pytest.raises(ah.TenantContextError):
            ah.require_tenant({"tenant_id": ""})

    def test_tenant_context_error_is_jwt_error_subclass(self):
        """Callers that catch JWTVerificationError also catch tenant errors."""
        from jwt_verifier import JWTVerificationError
        assert issubclass(ah.TenantContextError, JWTVerificationError)


# ─────────────────────────────────────────────────────────────────────
# verify_caller — no-token path.
# ─────────────────────────────────────────────────────────────────────


class TestVerifyCaller:
    def test_no_token_raises(self):
        from jwt_verifier import JWTVerificationError
        with pytest.raises(JWTVerificationError) as exc:
            ah.verify_caller({"headers": {}})
        assert "no token" in str(exc.value).lower()
