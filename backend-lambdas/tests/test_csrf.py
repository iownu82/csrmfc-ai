"""
Tests for backend-lambdas/_shared/csrf.py — H-8 double-submit CSRF.
"""
import pytest

import csrf


# ─────────────────────────────────────────────────────────────────────
# Token generation
# ─────────────────────────────────────────────────────────────────────


class TestGenerateToken:
    def test_token_length(self):
        t = csrf.generate_csrf_token()
        # token_urlsafe(32) → 43 chars (base64url of 32 bytes, no padding)
        assert len(t) == 43

    def test_tokens_are_unique(self):
        tokens = {csrf.generate_csrf_token() for _ in range(100)}
        assert len(tokens) == 100

    def test_url_safe_charset(self):
        t = csrf.generate_csrf_token()
        valid = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        assert set(t) <= valid


# ─────────────────────────────────────────────────────────────────────
# Method exemption
# ─────────────────────────────────────────────────────────────────────


class TestMethodExemption:
    @pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "get", "options"])
    def test_safe_methods_exempt(self, method):
        csrf.verify_csrf({"httpMethod": method, "path": "/audit"})

    def test_lowercase_method_normalized(self):
        csrf.verify_csrf({"httpMethod": "get", "path": "/audit"})


# ─────────────────────────────────────────────────────────────────────
# Path exemption
# ─────────────────────────────────────────────────────────────────────


class TestPathExemption:
    @pytest.mark.parametrize("path", [
        "/auth/login",
        "/auth/verify-srp",
        "/auth/forgot-password",
        "/auth/reset-password",
        "/auth/passkey/auth/options",
        "/healthz",
    ])
    def test_exempt_paths(self, path):
        # No CSRF cookie / header should still pass on these.
        csrf.verify_csrf({"httpMethod": "POST", "path": path})

    def test_exempt_path_with_subpath(self):
        # /auth/login/x should also be exempt as it falls under /auth/login/
        csrf.verify_csrf({
            "httpMethod": "POST",
            "path": "/auth/login/x"
        })


# ─────────────────────────────────────────────────────────────────────
# Bearer-only API client exemption
# ─────────────────────────────────────────────────────────────────────


class TestBearerExemption:
    def test_bearer_only_no_cookies_exempt(self):
        """API client: Authorization header, no bis3_* cookies → CSRF off."""
        csrf.verify_csrf({
            "httpMethod": "POST",
            "path": "/audit",
            "headers": {"Authorization": "Bearer abc.def.ghi"},
        })

    def test_bearer_with_session_cookie_still_checked(self):
        """Hybrid auth: bearer + bis3_access → still enforce CSRF."""
        with pytest.raises(csrf.CSRFError):
            csrf.verify_csrf({
                "httpMethod": "POST",
                "path": "/audit",
                "headers": {
                    "Authorization": "Bearer abc.def.ghi",
                    "Cookie": "bis3_access=xxx",
                },
            })


# ─────────────────────────────────────────────────────────────────────
# Double-submit validation
# ─────────────────────────────────────────────────────────────────────


class TestDoubleSubmit:
    def test_matching_cookie_and_header(self):
        tok = csrf.generate_csrf_token()
        csrf.verify_csrf({
            "httpMethod": "POST",
            "path": "/audit",
            "headers": {
                "Cookie": f"bis3_access=x; bis3_csrf={tok}",
                "X-CSRF-Token": tok,
            },
        })

    def test_mismatched_token_rejected(self):
        tok = csrf.generate_csrf_token()
        with pytest.raises(csrf.CSRFError) as exc:
            csrf.verify_csrf({
                "httpMethod": "POST",
                "path": "/audit",
                "headers": {
                    "Cookie": f"bis3_access=x; bis3_csrf={tok}",
                    "X-CSRF-Token": "wrong-token",
                },
            })
        assert "mismatch" in str(exc.value).lower()

    def test_missing_header_rejected(self):
        tok = csrf.generate_csrf_token()
        with pytest.raises(csrf.CSRFError) as exc:
            csrf.verify_csrf({
                "httpMethod": "POST",
                "path": "/audit",
                "headers": {"Cookie": f"bis3_access=x; bis3_csrf={tok}"},
            })
        assert "header" in str(exc.value).lower()

    def test_missing_cookie_rejected(self):
        tok = csrf.generate_csrf_token()
        with pytest.raises(csrf.CSRFError) as exc:
            csrf.verify_csrf({
                "httpMethod": "POST",
                "path": "/audit",
                "headers": {
                    "Cookie": "bis3_access=x",
                    "X-CSRF-Token": tok,
                },
            })
        assert "cookie" in str(exc.value).lower()

    def test_header_case_insensitive(self):
        tok = csrf.generate_csrf_token()
        csrf.verify_csrf({
            "httpMethod": "POST",
            "path": "/audit",
            "headers": {
                "cookie": f"bis3_access=x; bis3_csrf={tok}",
                "x-csrf-token": tok,
            },
        })


# ─────────────────────────────────────────────────────────────────────
# Mutating-method coverage
# ─────────────────────────────────────────────────────────────────────


class TestMutatingMethods:
    @pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
    def test_mutating_requires_csrf(self, method):
        with pytest.raises(csrf.CSRFError):
            csrf.verify_csrf({
                "httpMethod": method,
                "path": "/poam",
                "headers": {"Cookie": "bis3_access=x"},
            })
