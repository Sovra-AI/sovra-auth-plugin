import json
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey
from starlette.testclient import TestClient

from sovra_auth.config import AuthError, Profile
from sovra_auth.http import InvalidGrant
from sovra_auth.kubernetes import credential, exec_request
from sovra_auth.oidc import Oidc, Principal, Session
from sovra_auth.service import ResourcePolicy, ResourceVerifier, application
from sovra_auth.session import Sessions
from sovra_auth.vault import Vault
from sovra_auth.workload import TokenReviewVerifier, projected_token


class MemoryKeyring:
    def __init__(self):
        self.values = {}

    def get_password(self, service, account):
        return self.values.get((service, account))

    def set_password(self, service, account, value):
        self.values[(service, account)] = value

    def delete_password(self, service, account):
        self.values.pop((service, account), None)


@pytest.fixture
def profile():
    return Profile(
        "work", "https://id.example.com", "desktop", cluster_url="https://cluster.example.com"
    )


def saved(profile, expiry=None):
    return Session(
        profile.binding,
        "secret-id-token",
        "secret-access-token",
        "secret-refresh-token",
        "nonce",
        Principal(profile.issuer, "sam", "Sam", None, expiry or int(time.time()) + 300),
    )


def test_vault_binds_credentials_and_never_writes_tokens_to_files(profile, tmp_path):
    backend = MemoryKeyring()
    vault = Vault(backend, tmp_path / "state")
    session = saved(profile)
    with vault.lock(profile):
        vault.save(profile, session)
        assert vault.load(profile).access_token == session.access_token
    assert vault.load(replace(profile, client_id="different")) is None
    assert "secret-" not in repr(session)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert "secret-" not in path.read_text()
    vault.delete(profile)
    assert vault.load(profile) is None


def test_keychain_errors_do_not_echo_secrets(profile, tmp_path):
    class Broken(MemoryKeyring):
        def set_password(self, service, account, value):
            raise RuntimeError(value)

    vault = Vault(Broken(), tmp_path)
    with pytest.raises(AuthError) as failure:
        vault.save(profile, saved(profile))
    assert "secret-" not in str(failure.value)


def test_invalid_refresh_grant_removes_saved_credential(profile, tmp_path):
    vault = Vault(MemoryKeyring(), tmp_path)
    vault.save(profile, saved(profile, int(time.time()) - 1))

    class Expired:
        def discover(self):
            pass

        def refresh(self, previous):
            raise InvalidGrant("Sign in again.")

    sessions = Sessions(profile, vault, Expired())
    with pytest.raises(InvalidGrant):
        sessions.current()
    assert vault.load(profile) is None


def exec_info(profile, *, interactive=False, version="v1"):
    return json.dumps(
        {
            "kind": "ExecCredential",
            "apiVersion": "client.authentication.k8s.io/" + version,
            "spec": {"interactive": interactive, "cluster": {"server": profile.cluster_url}},
        }
    )


def test_exec_credentials_require_matching_cluster_and_api_version(profile):
    session = saved(profile)
    sessions = SimpleNamespace(profile=profile, current=lambda: session)
    result = credential(exec_info(profile), sessions)
    assert result["status"]["token"] == session.id_token
    assert result["status"]["expirationTimestamp"].endswith("Z")
    assert credential(exec_info(profile, version="v1beta1"), sessions)["apiVersion"].endswith(
        "v1beta1"
    )
    with pytest.raises(AuthError):
        exec_request(exec_info(replace(profile, cluster_url="https://attacker.test")), profile)
    with pytest.raises(AuthError):
        exec_request(exec_info(profile, version="v9"), profile)


def test_noninteractive_exec_never_opens_browser(profile):
    def expired():
        raise AuthError("expired")

    def forbidden():
        pytest.fail("browser opened without interactive permission")

    sessions = SimpleNamespace(profile=profile, current=expired, login=forbidden)
    with pytest.raises(AuthError):
        credential(exec_info(profile), sessions, allow_browser=True)
    with pytest.raises(AuthError):
        credential(exec_info(profile, interactive=True), sessions)


def test_resource_identity_is_per_request_and_not_an_id_token(profile):
    key = RSAKey.generate_key(2048, parameters={"kid": "key"})
    provider = Oidc(profile)
    provider.keys = KeySet([key])
    verifier = ResourceVerifier(
        profile, ResourcePolicy("sovra-api", frozenset({"identity:read"})), provider
    )
    verifier._updated = time.monotonic()
    now = int(time.time())

    def token(subject, **extra):
        return jwt.encode(
            {"alg": "RS256", "kid": "key"},
            {
                "iss": profile.issuer,
                "aud": "sovra-api",
                "sub": subject,
                "iat": now,
                "exp": now + 300,
                "scope": "identity:read",
                **extra,
            },
            key,
        )

    try:
        with TestClient(application(verifier, allowed_hosts=["testserver"])) as client:
            assert client.get("/v1/identity").status_code == 401
            sam = client.get("/v1/identity", headers={"Authorization": "Bearer " + token("sam")})
            sue = client.get("/v1/identity", headers={"Authorization": "Bearer " + token("sue")})
            assert sam.json()["account_id"] != sue.json()["account_id"]
            for invalid in [
                token("sam", aud="desktop"),
                token("sam", nonce="id-token"),
                token("sam", scope="other"),
                token("sam", exp=1),
            ]:
                assert (
                    client.get(
                        "/v1/identity", headers={"Authorization": "Bearer " + invalid}
                    ).status_code
                    == 401
                )
            assert client.get("/healthz", headers={"Host": "attacker.test"}).status_code == 400
            assert sam.headers["cache-control"] == "no-store"
    finally:
        verifier.close()


def test_workload_projection_rotates_and_reviews_audience(tmp_path):
    token_file = tmp_path / "projected-token"
    token_file.write_text("reviewer-one")
    seen = []

    def review(request):
        body = json.loads(request.content)
        seen.append(request.headers["authorization"])
        assert body["spec"]["audiences"] == ["sovra-workloads"]
        return httpx.Response(
            201,
            json={
                "status": {
                    "authenticated": True,
                    "audiences": ["sovra-workloads"],
                    "user": {"username": "system:serviceaccount:team:worker"},
                }
            },
        )

    verifier = TokenReviewVerifier(
        api_server="https://kubernetes.default.svc",
        ca_file=Path("unused"),
        reviewer_token=token_file,
        audience="sovra-workloads",
        allowed_accounts=frozenset({"system:serviceaccount:team:worker"}),
        client=httpx.Client(transport=httpx.MockTransport(review)),
    )
    try:
        assert verifier.verify("workload-one")["kind"] == "workload"
        token_file.write_text("reviewer-two")
        assert verifier.verify("workload-two")["subject"].endswith(":worker")
        assert seen == ["Bearer reviewer-one", "Bearer reviewer-two"]
        assert projected_token(token_file) == "reviewer-two"
    finally:
        verifier.close()


def test_refresh_rotation_is_serialized(profile, tmp_path):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    vault = Vault(MemoryKeyring(), tmp_path)
    vault.save(profile, saved(profile, int(time.time()) - 1))
    calls = []
    barrier = threading.Barrier(2)

    class Rotating:
        def discover(self):
            pass

        def refresh(self, previous):
            calls.append(previous.refresh_token)
            result = saved(profile)
            result.refresh_token = "rotated-refresh-token"
            return result

        def verify(self, token, nonce, access, **kwargs):
            return saved(profile).principal

    def current():
        barrier.wait(timeout=2)
        return Sessions(profile, vault, Rotating()).current()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [
            future.result(timeout=3) for future in [pool.submit(current), pool.submit(current)]
        ]
    assert calls == ["secret-refresh-token"]
    assert all(result.refresh_token == "rotated-refresh-token" for result in results)


def test_logout_removes_local_credentials_even_when_revocation_fails(profile, tmp_path):
    vault = Vault(MemoryKeyring(), tmp_path)
    vault.save(profile, saved(profile))

    class Offline:
        def revoke(self, session):
            raise AuthError("offline")

    result = Sessions(profile, vault, Offline()).logout()
    assert result["signed_out"] is True and result["remote_revocation"] == "unconfirmed"
    assert vault.load(profile) is None


def test_workload_review_rejects_another_audience_or_account(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("reviewer")
    for status in [
        {
            "authenticated": False,
            "audiences": ["expected"],
            "user": {"username": "system:serviceaccount:ns:ok"},
        },
        {
            "authenticated": True,
            "audiences": ["wrong"],
            "user": {"username": "system:serviceaccount:ns:ok"},
        },
        {
            "authenticated": True,
            "audiences": ["expected"],
            "user": {"username": "system:serviceaccount:other:ok"},
        },
    ]:
        client = httpx.Client(
            transport=httpx.MockTransport(
                lambda request, status=status: httpx.Response(201, json={"status": status})
            )
        )
        verifier = TokenReviewVerifier(
            api_server="https://cluster.example.com",
            ca_file=tmp_path / "unused",
            reviewer_token=token_file,
            audience="expected",
            allowed_accounts=frozenset({"system:serviceaccount:ns:ok"}),
            client=client,
        )
        try:
            with pytest.raises(AuthError):
                verifier.verify("untrusted-input")
        finally:
            verifier.close()


def test_resource_verifier_refreshes_public_keys_once_for_rotation(profile):
    old = RSAKey.generate_key(2048, parameters={"kid": "old"})
    new = RSAKey.generate_key(2048, parameters={"kid": "new"})
    provider = Oidc(profile)
    provider.keys = KeySet([old])
    calls = []

    def load():
        calls.append(True)
        provider.keys = KeySet([new])

    provider.load_keys = load
    verifier = ResourceVerifier(profile, ResourcePolicy("api"), provider)
    verifier._updated = time.monotonic() - 31
    now = int(time.time())
    token = jwt.encode(
        {"alg": "RS256", "kid": "new"},
        {"iss": profile.issuer, "aud": "api", "sub": "sam", "iat": now, "exp": now + 300},
        new,
    )
    try:
        assert verifier.verify(token)["subject"] == "sam"
        assert verifier.verify(token)["subject"] == "sam"
        assert calls == [True]
    finally:
        verifier.close()


def test_provider_revocation_clears_even_a_locally_unexpired_saved_session(profile, tmp_path):
    vault = Vault(MemoryKeyring(), tmp_path)
    vault.save(profile, saved(profile))

    class Revoked:
        def discover(self):
            pass

        def verify(self, *args, **kwargs):
            raise InvalidGrant("Sign in again.")

    with pytest.raises(InvalidGrant):
        Sessions(profile, vault, Revoked()).current()
    assert vault.load(profile) is None


@pytest.mark.parametrize("replaced", [False, True])
def test_cancel_cleanup_never_removes_a_newer_signin(profile, tmp_path, replaced):
    vault = Vault(MemoryKeyring(), tmp_path)
    original = saved(profile)
    current = replace(original, access_token="newer-private-token") if replaced else original
    vault.save(profile, current)
    revoked = []

    class Provider:
        def revoke(self, session):
            revoked.append(session)
            return "requested"

    removed = Sessions(profile, vault, Provider()).discard(original)
    assert removed is not replaced
    assert revoked == ([] if replaced else [original])
    assert vault.load(profile) == (current if replaced else None)
