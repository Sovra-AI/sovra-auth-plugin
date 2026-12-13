"""Provider failures give safe next steps, never reflected response text."""

import httpx
import pytest

from sovra_auth.config import AuthError, Profile
from sovra_auth.http import Http, InvalidGrant


@pytest.mark.parametrize(
    "body,status,fragment,kind",
    [
        ({"code": "invalid_credentials"}, 400, "email and password", AuthError),
        ({"code": 400, "error_code": "invalid_credentials"}, 400, "email and password", AuthError),
        ({"error_code": "mfa_verification_failed"}, 422, "new code", AuthError),
        ({"error": {"message": "INVALID_PASSWORD"}}, 400, "email and password", AuthError),
        ({"error": {"message": "EMAIL_NOT_FOUND"}}, 400, "email and password", AuthError),
        ({"code": "email_not_confirmed"}, 400, "confirmation email", AuthError),
        ({"code": "captcha_failed"}, 422, "browser", AuthError),
        ({"code": "mfa_verification_failed"}, 422, "new code", AuthError),
        ({"error": {"message": "TOKEN_EXPIRED"}}, 400, "Sign in again", InvalidGrant),
        ({"code": "refresh_token_not_found"}, 400, "Sign in again", InvalidGrant),
        ({"message": "private-marker"}, 429, "Wait", AuthError),
    ],
)
def test_failure_explains_the_next_step_without_reflecting_provider_text(
    body, status, fragment, kind
):
    body["private"] = "private-marker"
    client = Http(
        Profile("work", "https://id.example.com", "desktop"),
        httpx.Client(
            transport=httpx.MockTransport(lambda request: httpx.Response(status, json=body))
        ),
    )
    try:
        with pytest.raises(kind) as result:
            client.json("POST", "https://id.example.com/token")
        assert fragment in str(result.value)
        assert "private-marker" not in str(result.value)
    finally:
        client.close()


def test_unknown_error_text_is_never_echoed():
    client = Http(
        Profile("work", "https://id.example.com", "desktop"),
        httpx.Client(
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    400, json={"error": {"message": "PRIVATE-password-and-token"}}
                )
            )
        ),
    )
    try:
        with pytest.raises(AuthError) as result:
            client.json("POST", "https://id.example.com/token")
        assert "PRIVATE" not in str(result.value)
    finally:
        client.close()
