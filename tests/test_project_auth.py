"""Project sessions require online provider verification and completed MFA."""

import base64
import json
import time

import httpx
import pytest

from sovra_auth.config import AuthError
from sovra_auth.http import Http
from sovra_auth.project_auth import MfaChallenge, ProjectAuth
from sovra_auth.project_config import ProjectProfile


def token(profile, **overrides):
    now = int(time.time())
    claims = {
        "iss": profile.issuer,
        "aud": profile.project if profile.provider == "firebase" else "authenticated",
        "sub": "user-1",
        "iat": now,
        "exp": now + 300,
        "auth_time": now,
        "aal": "aal2",
        "firebase": {"tenant": profile.tenant} if profile.tenant else {},
    }
    claims.update(overrides)
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    # The mock provider recognizes this fixture. The adapter must actually ask
    # that provider; an unsigned payload alone is never accepted as identity.
    return f"header.{payload}.provider-validated-fixture"


def profile(kind):
    if kind == "firebase":
        return ProjectProfile(kind, "AIza" + "a" * 35, "example-project", "tenant-a")
    return ProjectProfile(kind, "sb_publishable_0123456789", "https://project.supabase.co")


@pytest.mark.parametrize("kind", ["firebase", "supabase_project"])
def test_password_login_uses_provider_user_verification(kind):
    config = profile(kind)
    credential = token(config)
    seen = []

    def handler(request):
        seen.append(request.url.path)
        if "signInWithPassword" in request.url.path or request.url.path.endswith("/token"):
            body = json.loads(request.content)
            assert body["email"] == "sam@example.com"
            assert body["password"] == "user-password"
            if kind == "firebase":
                assert body["tenantId"] == "tenant-a"
                return httpx.Response(
                    200, json={"idToken": credential, "refreshToken": "refresh-private"}
                )
            assert request.headers["apikey"] == config.public_key
            return httpx.Response(
                200, json={"access_token": credential, "refresh_token": "refresh-private"}
            )
        if kind == "firebase":
            assert json.loads(request.content)["idToken"] == credential
            return httpx.Response(
                200,
                json={
                    "users": [
                        {"localId": "user-1", "email": "sam@example.com", "emailVerified": True}
                    ]
                },
            )
        assert request.headers["authorization"] == "Bearer " + credential
        return httpx.Response(
            200,
            json={"id": "user-1", "email": "sam@example.com", "email_confirmed_at": "2026-01-01"},
        )

    auth = ProjectAuth(
        config,
        Http(config.transport_profile(), httpx.Client(transport=httpx.MockTransport(handler))),
    )
    try:
        session = auth.authenticate("sam@example.com", "user-password")
        assert session.principal.email == "sam@example.com"
        assert len(seen) >= 2
        assert "refresh-private" not in repr(session)
    finally:
        auth.close()


@pytest.mark.parametrize(
    "override",
    [
        {"aud": "another-project"},
        {"iss": "https://attacker.test"},
        {"sub": "different-user"},
        {"exp": 1},
        {"firebase": {"tenant": "tenant-b"}},
    ],
)
def test_even_provider_accepted_tokens_must_match_expected_project_context(override):
    config = profile("firebase")
    auth = ProjectAuth(
        config,
        Http(
            config.transport_profile(),
            httpx.Client(
                transport=httpx.MockTransport(
                    lambda request: httpx.Response(200, json={"users": [{"localId": "user-1"}]})
                )
            ),
        ),
    )
    try:
        with pytest.raises(AuthError):
            auth.verify(token(config, **override))
    finally:
        auth.close()


def test_decoded_token_cannot_authenticate_when_provider_rejects_it():
    config = profile("supabase_project")
    auth = ProjectAuth(
        config,
        Http(
            config.transport_profile(),
            httpx.Client(
                transport=httpx.MockTransport(
                    lambda request: httpx.Response(401, json={"message": "denied"})
                )
            ),
        ),
    )
    try:
        with pytest.raises(AuthError):
            auth.verify(token(config))
    finally:
        auth.close()


def test_firebase_totp_is_an_intermediate_state_until_verified():
    config = profile("firebase")
    credential = token(config, firebase={"tenant": "tenant-a", "sign_in_second_factor": "totp"})

    def handler(request):
        if "signInWithPassword" in request.url.path:
            return httpx.Response(
                200,
                json={
                    "mfaPendingCredential": "pending-private",
                    "mfaInfo": [{"mfaEnrollmentId": "factor-one", "totpInfo": {}}],
                },
            )
        if "mfaSignIn:finalize" in request.url.path:
            body = json.loads(request.content)
            assert body["totpVerificationInfo"] == {"verificationCode": "123456"}
            assert body["tenantId"] == "tenant-a"
            return httpx.Response(
                200, json={"idToken": credential, "refreshToken": "refresh-private"}
            )
        return httpx.Response(
            200, json={"users": [{"localId": "user-1", "mfaInfo": [{"totpInfo": {}}]}]}
        )

    auth = ProjectAuth(
        config,
        Http(config.transport_profile(), httpx.Client(transport=httpx.MockTransport(handler))),
    )
    try:
        pending = auth.authenticate("sam@example.com", "password")
        assert isinstance(pending, MfaChallenge)
        assert "pending-private" not in repr(pending)
        session = auth.verify_mfa(pending, "123456")
        assert session.principal.subject == "user-1"
        with pytest.raises(AuthError, match="expired"):
            auth.verify_mfa(pending, "123456")
    finally:
        auth.close()


def test_supabase_aal1_with_an_enrolled_factor_cannot_become_a_session():
    config = profile("supabase_project")
    credential = token(config, aal="aal1")
    factor = {
        "id": "11111111-2222-3333-4444-555555555555",
        "status": "verified",
        "factor_type": "totp",
    }

    def handler(request):
        if request.url.path.endswith("/token"):
            return httpx.Response(
                200, json={"access_token": credential, "refresh_token": "refresh-private"}
            )
        return httpx.Response(200, json={"id": "user-1", "factors": [factor]})

    auth = ProjectAuth(
        config,
        Http(config.transport_profile(), httpx.Client(transport=httpx.MockTransport(handler))),
    )
    try:
        pending = auth.authenticate("sam@example.com", "password")
        assert isinstance(pending, MfaChallenge)
        with pytest.raises(AuthError, match="second verification"):
            auth.verify(credential)
    finally:
        auth.close()


@pytest.mark.parametrize("factors", [None, {}, "invalid", [None]])
def test_malformed_factor_lists_fail_closed(factors):
    config = profile("supabase_project")
    auth = ProjectAuth(
        config,
        Http(
            config.transport_profile(),
            httpx.Client(
                transport=httpx.MockTransport(
                    lambda request: httpx.Response(200, json={"id": "user-1", "factors": factors})
                )
            ),
        ),
    )
    try:
        with pytest.raises(AuthError, match="verification methods"):
            auth.verify(token(config, aal="aal1"))
    finally:
        auth.close()


def test_future_authentication_time_is_rejected():
    config = profile("firebase")
    auth = ProjectAuth(
        config,
        Http(
            config.transport_profile(),
            httpx.Client(
                transport=httpx.MockTransport(
                    lambda request: httpx.Response(200, json={"users": [{"localId": "user-1"}]})
                )
            ),
        ),
    )
    try:
        with pytest.raises(AuthError):
            auth.verify(token(config, auth_time=int(time.time()) + 3600))
    finally:
        auth.close()


@pytest.mark.parametrize("mode", ["cancel", "missing_code", "bad_code", "success"])
def test_project_session_is_saved_only_after_completed_verification(mode, tmp_path):
    import threading
    from contextlib import nullcontext

    from sovra_auth.oidc import Principal, Session
    from sovra_auth.session import Sessions

    config = profile("firebase")
    cancel = threading.Event()
    completed = Session(
        config.binding,
        "id-private",
        "access-private",
        "refresh-private",
        "project",
        Principal(config.issuer, "user-1", "User", None, int(time.time()) + 300, config.tenant),
    )
    stored = []

    class TestVault:
        def lock(self, profile):
            return nullcontext()

        def save(self, profile, session):
            stored.append(session)

    class TestProvider(ProjectAuth):
        def authenticate(self, email, password):
            if mode == "cancel":
                cancel.set()
            return MfaChallenge(config.binding, "pending", "factor")

        def verify_mfa(self, challenge, code):
            assert not stored
            if mode == "bad_code":
                raise AuthError("Incorrect verification code.")
            return completed

    sessions = Sessions(config, TestVault(), TestProvider(config))
    try:
        if mode == "success":
            assert (
                sessions.login_project(
                    "sam@example.com", "password", request_code=lambda: "123456", cancel=cancel
                )
                is completed
            )
            assert stored == [completed]
        else:
            with pytest.raises(AuthError):
                sessions.login_project(
                    "sam@example.com",
                    "password",
                    request_code=None if mode == "missing_code" else lambda: "123456",
                    cancel=cancel,
                )
            assert not stored
    finally:
        sessions.close()


@pytest.mark.parametrize(
    "kind,unknown", [("firebase", False), ("firebase", True), ("supabase_project", False)]
)
def test_password_recovery_uses_provider_defaults_without_creating_a_session(kind, unknown):
    config = profile(kind)
    seen = []

    def handler(request):
        seen.append(request)
        body = json.loads(request.content)
        assert body["email"] == "sam@example.com"
        assert "password" not in body and "redirectTo" not in body
        if kind == "firebase":
            assert request.url.path.endswith("accounts:sendOobCode")
            assert body == {
                "email": "sam@example.com",
                "requestType": "PASSWORD_RESET",
                "tenantId": "tenant-a",
            }
        else:
            assert request.url.path.endswith("/recover")
            assert request.headers["apikey"] == config.public_key
        return (
            httpx.Response(400, json={"error": {"message": "EMAIL_NOT_FOUND"}})
            if unknown
            else httpx.Response(200, json={})
        )

    auth = ProjectAuth(
        config,
        Http(config.transport_profile(), httpx.Client(transport=httpx.MockTransport(handler))),
    )
    try:
        message = auth.recover("sam@example.com")
        assert message.startswith("If this address has a recoverable account")
        assert "sam@example.com" not in message
        assert len(seen) == 1
    finally:
        auth.close()
