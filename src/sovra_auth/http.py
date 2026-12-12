"""Bounded HTTPS transport with explicit endpoint and redirect policy."""

from __future__ import annotations

import json
import time

import httpx

from .config import AuthError, Profile, endpoint

MAX_RESPONSE = 256 * 1024


class Http:
    def __init__(self, profile: Profile, client: httpx.Client | None = None):
        self.profile = profile
        self.client = client or httpx.Client(
            timeout=httpx.Timeout(15, connect=5), follow_redirects=False, trust_env=False
        )

    def close(self) -> None:
        self.client.close()

    def checked_url(self, value: str) -> str:
        endpoint(value, loopback=self.profile.allow_loopback)
        if self.profile.issuer.startswith("https:") and not value.startswith("https:"):
            raise AuthError("The provider attempted to downgrade a secure connection.")
        return value

    def json(
        self,
        method: str,
        url: str,
        *,
        data: dict | None = None,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
        allow_empty: bool = False,
    ) -> dict:
        self.checked_url(url)
        if data is not None and body is not None:
            raise AuthError("Use one request body format.")
        try:
            with self.client.stream(
                method,
                url,
                data=data,
                json=body,
                headers={"Accept": "application/json", **(headers or {})},
            ) as response:
                chunks = bytearray()
                deadline = time.monotonic() + 30
                for chunk in response.iter_bytes():
                    chunks.extend(chunk)
                    if time.monotonic() > deadline:
                        raise AuthError("The provider response took too long.")
                    if len(chunks) > MAX_RESPONSE:
                        raise AuthError("The provider response exceeded the size limit.")
                if response.status_code == 400:
                    try:
                        error = json.loads(chunks).get("error")
                    except (ValueError, AttributeError):
                        error = None
                    if error == "invalid_grant":
                        raise InvalidGrant(
                            "The saved sign-in expired or was revoked. Sign in again."
                        )
                if allow_empty and response.status_code in {200, 204}:
                    return {}
                if response.status_code not in {200, 201}:
                    raise AuthError(
                        "The provider did not accept the request. Check setup and retry."
                    )
                result = json.loads(chunks)
                if not isinstance(result, dict):
                    raise ValueError("object required")
                return result
        except (httpx.HTTPError, ValueError):
            raise AuthError(
                "The provider could not be reached or returned an unreadable response."
            ) from None


class InvalidGrant(AuthError):
    """An unusable refresh credential must not remain stored."""
