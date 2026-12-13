"""Provider setup must produce exact trust settings, never guess from cloud keys."""

from urllib.parse import parse_qs, urlsplit

import pytest

from sovra_auth.config import AuthError
from sovra_auth.oidc import Attempt, Oidc
from sovra_auth.providers import provider_profile


def test_supabase_project_derives_auth_issuer():
    profile = provider_profile(
        "supabase", client_id="registered-client", address="https://example.supabase.co/"
    )
    assert profile.issuer == "https://example.supabase.co/auth/v1"
    assert (
        provider_profile("supabase", client_id="registered-client", address=profile.issuer)
        == profile
    )


def test_google_requires_desktop_client_not_project_api_key():
    profile = provider_profile("google", client_id="123-abc.apps.googleusercontent.com")
    assert profile.issuer == "https://accounts.google.com"
    assert profile.callback_port == 0
    with pytest.raises(AuthError, match="Desktop"):
        provider_profile("google", client_id="AIza-not-an-oauth-client")


@pytest.mark.parametrize(
    "cloud,host",
    [
        ("public", "login.microsoftonline.com"),
        ("government", "login.microsoftonline.us"),
        ("china", "login.partner.microsoftonline.cn"),
    ],
)
def test_entra_binds_exact_tenant_and_cloud(cloud, host):
    tenant = "11111111-2222-3333-4444-555555555555"
    profile = provider_profile(
        "entra", client_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", tenant=tenant, cloud=cloud
    )
    assert profile.issuer == f"https://{host}/{tenant}/v2.0"
    oidc = Oidc(profile)
    try:
        oidc.metadata = {"authorization_endpoint": f"https://{host}/{tenant}/oauth2/v2.0/authorize"}
        query = parse_qs(
            urlsplit(oidc.authorization_url(Attempt("http://127.0.0.1:45876/callback"))).query
        )
        assert set(query["scope"][0].split()) == {"openid", "profile", "email", "offline_access"}
    finally:
        oidc.close()


@pytest.mark.parametrize("tenant", ["common", "organizations", "../other", "example.com"])
def test_entra_does_not_guess_tenant_from_alias(tenant):
    with pytest.raises(AuthError, match="Directory"):
        provider_profile("entra", client_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", tenant=tenant)


@pytest.mark.parametrize(
    "client",
    ["sb_secret_admin", "sb_publishable_key", "eyJhbGci.a.b", "-----BEGIN PRIVATE KEY-----"],
)
def test_wrong_keys_are_rejected_without_echoing_them(client):
    with pytest.raises(AuthError) as caught:
        provider_profile("supabase", address="https://example.supabase.co", client_id=client)
    assert client not in str(caught.value)


@pytest.mark.parametrize(
    "address",
    [
        "http://example.supabase.co",
        "https://example.supabase.co/dashboard",
        "https://example.supabase.co?secret=no",
        "https://user:pass@example.supabase.co",
    ],
)
def test_supabase_rejects_ambiguous_project_addresses(address):
    with pytest.raises(AuthError):
        provider_profile("supabase", address=address, client_id="client")


def test_generic_oidc_retains_exact_issuer():
    profile = provider_profile(
        "oidc", address="https://example.com/realms/team", client_id="client"
    )
    assert profile.issuer == "https://example.com/realms/team"


def test_unsupported_adapter_cannot_look_successful():
    with pytest.raises(AuthError):
        provider_profile("firebase", client_id="project")


def test_cli_provider_configuration_produces_usable_profile(tmp_path):
    from sovra_auth.cli import parser, run
    from sovra_auth.config import Profile

    destination = tmp_path / "profile.json"
    result = run(
        parser().parse_args(
            [
                "configure",
                "--output",
                str(destination),
                "--name",
                "work",
                "--provider",
                "supabase",
                "--address",
                "https://example.supabase.co",
                "--client-id",
                "registered-client",
            ]
        )
    )
    assert result["saved"] == str(destination)
    assert Profile.load(destination).issuer == "https://example.supabase.co/auth/v1"
    with pytest.raises(AuthError, match="new filename"):
        run(
            parser().parse_args(
                [
                    "configure",
                    "--output",
                    str(destination),
                    "--name",
                    "work",
                    "--provider",
                    "google",
                    "--client-id",
                    "123-abc.apps.googleusercontent.com",
                ]
            )
        )


def test_cli_provider_honors_explicit_registered_return_port(tmp_path):
    from sovra_auth.cli import parser, run
    from sovra_auth.config import Profile

    destination = tmp_path / "profile.json"
    run(
        parser().parse_args(
            [
                "configure",
                "--output",
                str(destination),
                "--name",
                "work",
                "--provider",
                "supabase",
                "--address",
                "https://example.supabase.co",
                "--client-id",
                "registered-client",
                "--callback-port",
                "49123",
            ]
        )
    )
    assert Profile.load(destination).callback_port == 49123
