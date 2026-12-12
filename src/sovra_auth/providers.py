"""Provider-specific public setup, shared by trusted entry points.

Cloud account sign-in and project-user authentication are separate protocols.
Never reinterpret API keys or administrator credentials as an OAuth client ID.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .config import AuthError, Profile, endpoint

_ENTRA_HOSTS = {
    "public": "login.microsoftonline.com",
    "government": "login.microsoftonline.us",
    "china": "login.partner.microsoftonline.cn",
}
_GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _client(value: str) -> str:
    value = value.strip()
    if value.startswith(("sb_secret_", "sb_publishable_", "eyJ", "AIza", "-----BEGIN")):
        raise AuthError(
            "Use the application's public client ID. An API key, token or private key cannot sign you in here."
        )
    return value


def provider_profile(
    provider: str,
    *,
    client_id: str,
    address: str = "",
    tenant: str = "",
    cloud: str = "public",
    name: str = "work",
) -> Profile:
    """Resolve only explicit supported presets; validation makes no network calls."""
    if not all(
        isinstance(value, str) for value in (provider, client_id, address, tenant, cloud, name)
    ):
        raise AuthError("Enter text in the connection fields.")
    raw_client = client_id.strip()
    if provider == "google":
        if not re.fullmatch(r"[A-Za-z0-9-]+\.apps\.googleusercontent\.com", raw_client):
            raise AuthError("Copy the client ID from a Google Cloud Desktop app registration.")
        return Profile(name, "https://accounts.google.com", raw_client, callback_port=0)
    client_id = _client(raw_client)
    if provider == "supabase":
        address = address.strip().rstrip("/")
        endpoint(address)
        parts = urlsplit(address)
        if parts.query or parts.path not in {"", "/auth/v1"}:
            raise AuthError("Copy the Supabase project URL, without a dashboard path or query.")
        issuer = address if parts.path == "/auth/v1" else address + "/auth/v1"
        return Profile(name, issuer, client_id)
    if provider == "entra":
        tenant = tenant.strip()
        if not _GUID.fullmatch(tenant):
            raise AuthError("Copy the Directory (tenant) ID from Microsoft Entra's Overview page.")
        if not _GUID.fullmatch(client_id):
            raise AuthError(
                "Copy the Application (client) ID from the Microsoft Entra app registration."
            )
        if cloud not in _ENTRA_HOSTS:
            raise AuthError("Choose your Microsoft cloud: public, US Government or China.")
        issuer = f"https://{_ENTRA_HOSTS[cloud]}/{tenant.lower()}/v2.0"
        return Profile(
            name,
            issuer,
            client_id.lower(),
            scopes=("openid", "profile", "email", "offline_access"),
        )
    if provider == "oidc":
        return Profile(name, address.strip(), client_id)
    raise AuthError(
        "Choose a supported sign-in provider. Project-user services need their own adapter."
    )
