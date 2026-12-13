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
                if allow_empty and response.status_code in {200, 204}:
                    return {}
                if response.status_code not in {200, 201}:
                    raise _rejection(response.status_code, chunks)
                result = json.loads(chunks)
                if not isinstance(result, dict):
                    raise ValueError("object required")
                return result
        except (httpx.HTTPError, ValueError):
            raise AuthError(
                "The provider could not be reached or returned an unreadable response."
            ) from None


class UnknownAccount(AuthError):
    """Keep recovery responses identical whether or not the account exists."""


class InvalidGrant(AuthError):
    """An unusable refresh credential must not remain stored."""


def _rejection(status: int, payload: bytes | bytearray) -> AuthError:
    """Only documented codes select fixed copy; never reflect server messages."""
    if status == 429:
        return AuthError("Too many sign-in attempts. Wait a few minutes, then try again.")
    if status >= 500:
        return AuthError("Your sign-in service is temporarily unavailable. Retry shortly.")
    try:
        value = json.loads(payload)
        # Supabase Auth returns the HTTP status in code and the reason in error_code.
        code = value.get("error_code")
        if not isinstance(code, str):
            code = value.get("code")
        error = value.get("error")
        if not isinstance(code, str):
            code = error.get("message") if isinstance(error, dict) else error
        if not isinstance(code, str) or len(code) > 128:
            code = None
    except (ValueError, AttributeError):
        code = None
    if status in {400, 401, 403, 422}:
        if code in {
            "invalid_grant",
            "TOKEN_EXPIRED",
            "INVALID_REFRESH_TOKEN",
            "USER_NOT_FOUND",
            "refresh_token_not_found",
            "refresh_token_already_used",
            "session_not_found",
        }:
            return InvalidGrant("The saved sign-in expired or was revoked. Sign in again.")
        if code in {
            "invalid_credentials",
            "INVALID_PASSWORD",
            "EMAIL_NOT_FOUND",
            "INVALID_LOGIN_CREDENTIALS",
        }:
            error_type = UnknownAccount if code == "EMAIL_NOT_FOUND" else AuthError
            return error_type(
                "Check your account email and password, then try again. Use your provider's account recovery if needed."
            )
        if code == "email_not_confirmed":
            return AuthError(
                "Open your confirmation email and confirm your address, then try signing in again."
            )
        if code in {"USER_DISABLED", "user_banned"}:
            return AuthError(
                "This account is unavailable. Ask the person who manages your account for help."
            )
        if code in {"captcha_failed", "MISSING_RECAPTCHA_TOKEN", "INVALID_RECAPTCHA_TOKEN"}:
            return AuthError(
                "This service requires a browser security check. Use its browser sign-in option or ask your project owner to provide one. No session was saved."
            )
        if code in {"mfa_verification_failed", "INVALID_VERIFICATION_CODE"}:
            return AuthError(
                "The verification code was not accepted. Sign in again and enter a new code from your authenticator app."
            )
        if code in {"mfa_challenge_expired", "SESSION_EXPIRED"}:
            return AuthError(
                "The verification attempt expired. Sign in again to get a fresh attempt."
            )
        if code in {"OPERATION_NOT_ALLOWED", "operation_not_supported", "provider_disabled"}:
            return AuthError(
                "This sign-in method is not enabled for the project. Ask its owner which sign-in method to use."
            )
    return AuthError(
        "The provider did not accept the request. Check the connection details and retry."
    )
