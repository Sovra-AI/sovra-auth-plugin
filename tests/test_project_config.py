"""Direct project login must not confuse admin credentials, projects or tenants."""

import base64
import json

import pytest

from sovra_auth.config import AuthError
from sovra_auth.project_config import ProjectProfile


@pytest.mark.parametrize(
    "key", ["sb_secret_admin", "service-account.json", "-----BEGIN PRIVATE KEY-----"]
)
def test_project_profile_rejects_administrator_credentials(key):
    with pytest.raises(AuthError) as caught:
        ProjectProfile("supabase_project", key, "https://project.supabase.co")
    assert key not in str(caught.value)


def test_legacy_service_role_key_is_rejected_but_anon_key_is_public():
    def key(role):
        payload = base64.urlsafe_b64encode(json.dumps({"role": role}).encode()).decode().rstrip("=")
        return f"header.{payload}.signature"

    with pytest.raises(AuthError):
        ProjectProfile("supabase_project", key("service_role"), "https://project.supabase.co")
    profile = ProjectProfile("supabase_project", key("anon"), "https://project.supabase.co")
    assert profile.issuer == "https://project.supabase.co/auth/v1"


def test_firebase_project_and_tenant_are_separate_trust_settings():
    key = "AIza" + "a" * 35
    first = ProjectProfile("firebase", key, "example-project", "tenant-a")
    second = ProjectProfile("firebase", key, "example-project", "tenant-b")
    assert first.binding != second.binding
    assert first.issuer == "https://securetoken.google.com/example-project"
    assert key not in repr(first)


def test_project_keys_are_not_oauth_client_ids():
    with pytest.raises(AuthError):
        ProjectProfile("firebase", "123-app.apps.googleusercontent.com", "example-project")
    with pytest.raises(AuthError):
        ProjectProfile(
            "supabase_project", "sb_publishable_0123456789", "https://project.supabase.co/auth/v1"
        )


def test_firebase_tenants_do_not_link_accounts_with_the_same_user_id():
    from sovra_auth.oidc import Principal

    a = Principal("https://securetoken.google.com/project", "same-user", "A", None, 123, "tenant-a")
    b = Principal("https://securetoken.google.com/project", "same-user", "B", None, 123, "tenant-b")
    assert a.account_id != b.account_id


@pytest.mark.parametrize("address", ["http://127.0.0.1:54321", "http://[::1]:54321"])
def test_local_docker_supabase_uses_its_literal_loopback_address(address):
    profile = ProjectProfile("supabase_project", "sb_publishable_0123456789", address)
    assert profile.transport_profile().allow_loopback
    assert profile.issuer == address + "/auth/v1"


@pytest.mark.parametrize(
    "address",
    [
        "http://localhost:54321",
        "http://192.168.1.2:54321",
        "http://project.supabase.co",
        "http://127.0.0.1.example.com",
        "http://user@127.0.0.1:54321",
    ],
)
def test_project_http_never_sends_credentials_to_other_hosts(address):
    with pytest.raises(AuthError):
        ProjectProfile("supabase_project", "sb_publishable_0123456789", address)
