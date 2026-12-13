"""
Tests for backend-lambdas/_shared/jwt_verifier.py

Covers:
  - H-2 authlib migration (RS256 algorithm allowlist, alg-confusion attacks)
  - M-7 UUID shape validation on tenant_id and sub
  - Error paths: expired, wrong client_id, wrong token_use, wrong issuer,
                 tampered signature, missing kid, malformed header
"""
import json
import base64
import time

import pytest

from authlib.jose import JsonWebKey, JsonWebToken


# ─────────────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────────────


@pytest.fixture
def jwt_module(monkeypatch):
    """Fresh import of jwt_verifier so module-level state doesn't leak."""
    import importlib
    import jwt_verifier as jv
    importlib.reload(jv)
    yield jv


@pytest.fixture
def signing_keypair():
    """Generate an RSA JWK pair with a known kid."""
    key = JsonWebKey.generate_key("RSA", 2048, is_private=True)
    jwk_private = key.as_dict()
    jwk_private["kid"] = "test-kid-1"
    jwk_public = {k: v for k, v in jwk_private.items()
                  if k not in ("d", "p", "q", "dp", "dq", "qi")}
    jwk_public["kid"] = "test-kid-1"
    jwk_public["use"] = "sig"
    jwk_public["alg"] = "RS256"
    return jwk_private, jwk_public, key


def _issue_token(key, header_overrides=None, payload_overrides=None,
                 payload=None, issuer="https://cognito-idp.us-gov-west-1.amazonaws.com/us-gov-west-1_test",
                 alg="RS256"):
    """Helper to issue a signed token with overridable fields."""
    now = int(time.time())
    header = {"alg": alg, "kid": "test-kid-1", "typ": "JWT"}
    if header_overrides:
        header.update(header_overrides)
    body = {
        "iss": issuer,
        "sub": "123e4567-e89b-12d3-a456-426614174000",
        "token_use": "access",
        "client_id": "test-client-abc",
        "exp": now + 3600,
        "iat": now,
        "username": "alice",
    }
    if payload is not None:
        body = payload
    if payload_overrides:
        body.update(payload_overrides)
    jwt = JsonWebToken([alg])
    return jwt.encode(header, body, key).decode()


# ─────────────────────────────────────────────────────────────────────
# M-7: UUID shape validation
# ─────────────────────────────────────────────────────────────────────


class TestUUIDValidation:
    def test_valid_uuid_passes(self, jwt_module):
        assert jwt_module._validated_uuid(
            "123e4567-e89b-12d3-a456-426614174000"
        ) == "123e4567-e89b-12d3-a456-426614174000"

    def test_nil_uuid_passes(self, jwt_module):
        assert jwt_module._validated_uuid(
            "00000000-0000-0000-0000-000000000000"
        ) is not None

    def test_uppercase_uuid_passes(self, jwt_module):
        assert jwt_module._validated_uuid(
            "123E4567-E89B-12D3-A456-426614174000"
        ) is not None

    def test_short_string_rejected(self, jwt_module):
        assert jwt_module._validated_uuid("BAD") is None

    def test_empty_string_rejected(self, jwt_module):
        assert jwt_module._validated_uuid("") is None

    def test_none_rejected(self, jwt_module):
        assert jwt_module._validated_uuid(None) is None

    def test_integer_rejected(self, jwt_module):
        assert jwt_module._validated_uuid(12345) is None

    def test_sql_injection_payload_rejected(self, jwt_module):
        assert jwt_module._validated_uuid("'; DROP TABLE users;--") is None

    def test_wrong_segment_lengths_rejected(self, jwt_module):
        # 7-4-4-4-12 (first segment too short)
        assert jwt_module._validated_uuid(
            "123e456-e89b-12d3-a456-426614174000"
        ) is None

    def test_non_hex_chars_rejected(self, jwt_module):
        assert jwt_module._validated_uuid(
            "g23e4567-e89b-12d3-a456-426614174000"
        ) is None


# ─────────────────────────────────────────────────────────────────────
# extract_user_info behavior
# ─────────────────────────────────────────────────────────────────────


class TestExtractUserInfo:
    def test_returns_all_fields(self, jwt_module):
        claims = {
            "sub": "123e4567-e89b-12d3-a456-426614174000",
            "cognito:username": "alice",
            "email": "alice@acme.com",
            "cognito:groups": ["staff"],
            "custom:role": "issm",
            "custom:tenant_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        }
        info = jwt_module.extract_user_info(claims)
        assert info["user_id"] == "123e4567-e89b-12d3-a456-426614174000"
        assert info["email"] == "alice@acme.com"
        assert info["groups"] == ["staff"]
        assert info["role"] == "issm"
        assert info["tenant_id"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    def test_non_uuid_tenant_blanked(self, jwt_module):
        """M-7: a non-UUID tenant_id yields None, fail-closed."""
        claims = {"sub": "123e4567-e89b-12d3-a456-426614174000",
                  "custom:tenant_id": "not-a-uuid"}
        assert jwt_module.extract_user_info(claims)["tenant_id"] is None

    def test_non_uuid_sub_blanked(self, jwt_module):
        """M-7: a non-UUID sub yields user_id = None."""
        claims = {"sub": "garbage"}
        assert jwt_module.extract_user_info(claims)["user_id"] is None


# ─────────────────────────────────────────────────────────────────────
# H-2 authlib migration — RS256 allowlist
# ─────────────────────────────────────────────────────────────────────


class TestAlgorithmAllowlist:
    def test_hs256_confusion_attack_rejected(self, jwt_module, signing_keypair):
        """
        H-2: python-jose CVE-2024-33663 was an algorithm confusion attack
        where a token header claiming HS256 could be verified against an
        RSA public key. authlib's JsonWebToken(['RS256']) pins the
        allowlist at construction time, blocking this entirely.
        """
        private, public, _key = signing_keypair
        jwt_module._jwks_cache = {"keys": [public]}
        # Try to issue an HS256 token with the symmetric "secret" being
        # the public key material (classic confusion attack).
        tok = _issue_token(
            key="pretend-secret",
            header_overrides={"alg": "HS256"},
            alg="HS256",
        )
        with pytest.raises(jwt_module.JWTVerificationError) as exc:
            jwt_module.verify_access_token(tok)
        assert "verification failed" in str(exc.value).lower()

    def test_none_alg_rejected(self, jwt_module, signing_keypair):
        _, public, _ = signing_keypair
        jwt_module._jwks_cache = {"keys": [public]}
        # Hand-craft an unsigned "none" alg token (base64 pieces)
        header = base64.urlsafe_b64encode(
            json.dumps({"alg": "none", "kid": "test-kid-1"}).encode()
        ).rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": jwt_module.COGNITO_ISSUER,
                "sub": "123e4567-e89b-12d3-a456-426614174000",
                "token_use": "access", "client_id": "test-client-abc",
                "exp": int(time.time()) + 3600,
            }).encode()
        ).rstrip(b"=").decode()
        tok = f"{header}.{payload}."
        with pytest.raises(jwt_module.JWTVerificationError):
            jwt_module.verify_access_token(tok)


# ─────────────────────────────────────────────────────────────────────
# Token round-trip error paths
# ─────────────────────────────────────────────────────────────────────


class TestTokenErrors:
    def test_empty_token(self, jwt_module):
        with pytest.raises(jwt_module.JWTVerificationError):
            jwt_module.verify_access_token("")

    def test_missing_kid(self, jwt_module):
        header = base64.urlsafe_b64encode(
            json.dumps({"alg": "RS256"}).encode()
        ).rstrip(b"=").decode()
        with pytest.raises(jwt_module.JWTVerificationError) as exc:
            jwt_module.verify_access_token(f"{header}.body.sig")
        assert "kid" in str(exc.value)

    def test_malformed_segments(self, jwt_module):
        with pytest.raises(jwt_module.JWTVerificationError):
            jwt_module._get_unverified_header("onlyonepart")

    def test_malformed_base64(self, jwt_module):
        with pytest.raises(jwt_module.JWTVerificationError):
            jwt_module._get_unverified_header("not.a.jwt")

    def test_expired_token_rejected(self, jwt_module, signing_keypair):
        private, public, key = signing_keypair
        jwt_module._jwks_cache = {"keys": [public]}
        now = int(time.time())
        tok = _issue_token(key, payload={
            "iss": jwt_module.COGNITO_ISSUER,
            "sub": "123e4567-e89b-12d3-a456-426614174000",
            "token_use": "access",
            "client_id": "test-client-abc",
            "exp": now - 60,
            "iat": now - 3600,
        })
        with pytest.raises(jwt_module.JWTVerificationError) as exc:
            jwt_module.verify_access_token(tok)
        assert "expired" in str(exc.value).lower()

    def test_wrong_client_id_rejected(self, jwt_module, signing_keypair):
        _, public, key = signing_keypair
        jwt_module._jwks_cache = {"keys": [public]}
        tok = _issue_token(key, payload_overrides={"client_id": "evil-client"})
        with pytest.raises(jwt_module.JWTVerificationError) as exc:
            jwt_module.verify_access_token(tok)
        assert "different client" in str(exc.value).lower()

    def test_wrong_issuer_rejected(self, jwt_module, signing_keypair):
        _, public, key = signing_keypair
        jwt_module._jwks_cache = {"keys": [public]}
        tok = _issue_token(key, payload_overrides={"iss": "https://evil.example/"})
        with pytest.raises(jwt_module.JWTVerificationError):
            jwt_module.verify_access_token(tok)

    def test_tampered_signature_rejected(self, jwt_module, signing_keypair):
        _, public, key = signing_keypair
        jwt_module._jwks_cache = {"keys": [public]}
        tok = _issue_token(key)
        parts = tok.split(".")
        tampered = f"{parts[0]}.{parts[1]}.AAAA{parts[2][4:]}"
        with pytest.raises(jwt_module.JWTVerificationError):
            jwt_module.verify_access_token(tampered)

    def test_access_used_as_id_rejected(self, jwt_module, signing_keypair):
        _, public, key = signing_keypair
        jwt_module._jwks_cache = {"keys": [public]}
        tok = _issue_token(key, payload_overrides={
            "token_use": "id",
            "aud": "test-client-abc",
        })
        del_tok_payload = json.loads(
            base64.urlsafe_b64decode(
                tok.split(".")[1] + "=" * (-len(tok.split(".")[1]) % 4)
            )
        )
        # Verify that passing an ID token to verify_access_token is rejected.
        with pytest.raises(jwt_module.JWTVerificationError) as exc:
            jwt_module.verify_access_token(tok)
        assert "token type" in str(exc.value).lower()


class TestHappyPath:
    def test_valid_access_token(self, jwt_module, signing_keypair):
        _, public, key = signing_keypair
        jwt_module._jwks_cache = {"keys": [public]}
        tok = _issue_token(key)
        claims = jwt_module.verify_access_token(tok)
        assert claims["sub"] == "123e4567-e89b-12d3-a456-426614174000"
        assert claims["client_id"] == "test-client-abc"

    def test_valid_id_token(self, jwt_module, signing_keypair):
        _, public, key = signing_keypair
        jwt_module._jwks_cache = {"keys": [public]}
        tok = _issue_token(key, payload={
            "iss": jwt_module.COGNITO_ISSUER,
            "sub": "123e4567-e89b-12d3-a456-426614174000",
            "token_use": "id",
            "aud": "test-client-abc",
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        })
        claims = jwt_module.verify_id_token(tok)
        assert claims["token_use"] == "id"
