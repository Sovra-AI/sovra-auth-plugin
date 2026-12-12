import base64
import hashlib
import time
from urllib.parse import urlencode

import httpx
import pytest
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey

from sovra_auth.config import AuthError, Profile
from sovra_auth.http import Http
from sovra_auth.oidc import Attempt, Oidc


@pytest.fixture(scope="module")
def key():
    return RSAKey.generate_key(2048, parameters={"kid": "test-key"})


def provider(key):
    result = Oidc(Profile("work", "https://id.example.com", "desktop"))
    result.keys = KeySet([key])
    return result


def claims():
    now = int(time.time())
    return {
        "iss": "https://id.example.com",
        "aud": "desktop",
        "sub": "sam",
        "nonce": "nonce",
        "iat": now,
        "exp": now + 300,
        "email": "sam@example.com",
        "email_verified": True,
    }


def signed(key, data):
    return jwt.encode({"alg": "RS256", "kid": "test-key"}, data, key)


@pytest.mark.parametrize(
    "claim,value",
    [
        ("iss", "https://attacker.test"),
        ("aud", "another"),
        ("nonce", "wrong"),
        ("exp", 1),
        ("iat", 4_000_000_000),
        ("azp", "another"),
        ("sub", ""),
    ],
)
def test_reject_bad_signed_claims(key, claim, value):
    changed = claims()
    changed[claim] = value
    oidc = provider(key)
    try:
        with pytest.raises(AuthError):
            oidc.verify(signed(key, changed), "nonce")
    finally:
        oidc.close()


def test_valid_signature_and_verified_email(key):
    oidc = provider(key)
    try:
        assert oidc.verify(signed(key, claims()), "nonce").email == "sam@example.com"
        changed = claims()
        changed["email_verified"] = False
        assert oidc.verify(signed(key, changed), "nonce").email is None
        wrong = RSAKey.generate_key(2048, parameters={"kid": "test-key"})
        with pytest.raises(AuthError):
            oidc.verify(signed(wrong, claims()), "nonce")
    finally:
        oidc.close()


def test_access_hash_is_checked(key):
    data = claims()
    digest = hashlib.sha256(b"correct").digest()
    data["at_hash"] = base64.urlsafe_b64encode(digest[:16]).rstrip(b"=").decode()
    oidc = provider(key)
    try:
        assert oidc.verify(signed(key, data), "nonce", "correct")
        with pytest.raises(AuthError):
            oidc.verify(signed(key, data), "nonce", "substituted")
    finally:
        oidc.close()


def test_callback_is_state_bound_and_one_use():
    attempt = Attempt("http://127.0.0.1:1234/callback")
    assert attempt.code("/callback?state=wrong&code=secret") is None
    assert attempt.code("/callback?" + urlencode({"state": "unicode-𝄞", "code": "x"})) is None
    valid = "/callback?" + urlencode({"state": attempt.state, "code": "one-use"})
    assert attempt.code(valid + "&code=duplicate") is None
    assert attempt.code(valid) == "one-use"
    with pytest.raises(AuthError):
        attempt.code(valid)
    assert "one-use" not in repr(attempt)


def test_discovery_rejects_issuer_substitution():
    profile = Profile("work", "https://id.example.com", "desktop")
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"issuer": "https://attacker.test"})
    )
    oidc = Oidc(profile, Http(profile, httpx.Client(transport=transport)))
    try:
        with pytest.raises(AuthError, match="issuer"):
            oidc.discover()
    finally:
        oidc.close()
