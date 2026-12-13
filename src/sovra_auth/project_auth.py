"""Direct project-user authentication, distinct from public-client OIDC.

Every accepted token is checked by its provider's authenticated user endpoint.
JWT payload fields are inspected only after that server validation; decoding alone
never authenticates anyone. An unfinished MFA challenge never creates a session.
"""

from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode

from .config import AuthError
from .http import Http, UnknownAccount
from .oidc import Principal, Session, _text
from .project_config import ProjectProfile


@dataclass(repr=False)
class MfaChallenge:
    binding: str
    pending: str
    factor_id: str
    access_token: str | None = None
    refresh_token: str | None = None
    subject: str | None = None
    deadline: float = field(default_factory=lambda: time.monotonic() + 300)
    attempts: int = 0
    consumed: bool = False

    def __repr__(self) -> str:
        return "MfaChallenge(<credentials redacted>)"


def _factors(user: dict, key: str) -> list[dict]:
    factors = user.get(key, [])
    if (
        not isinstance(factors, list)
        or len(factors) > 16
        or any(not isinstance(item, dict) for item in factors)
    ):
        raise AuthError("The account's verification methods could not be read.")
    return factors


class ProjectAuth:
    def __init__(self, profile: ProjectProfile, http: Http | None = None):
        self.profile = profile
        self.http = http or Http(profile.transport_profile())

    def close(self) -> None:
        self.http.close()

    def discover(self) -> None:
        # These APIs have fixed documented endpoints, not OIDC discovery.
        return None

    def _firebase_url(self, action: str, *, version: str = "v1") -> str:
        return f"https://identitytoolkit.googleapis.com/{version}/{action}?" + urlencode(
            {"key": self.profile.public_key}
        )

    def _tenant(self, body: dict) -> dict:
        return {**body, **({"tenantId": self.profile.tenant} if self.profile.tenant else {})}

    def _supabase_headers(self, token: str | None = None) -> dict:
        return {
            "apikey": self.profile.public_key,
            **({"Authorization": f"Bearer {token}"} if token else {}),
        }

    def recover(self, email: str) -> str:
        """Ask the configured provider to send its own password reset email.

        No reset token, new password or authenticated session crosses this API.
        Project owners retain their configured recovery page and email templates.
        """
        if (
            not isinstance(email, str)
            or not 3 <= len(email) <= 254
            or "@" not in email
            or any(character.isspace() or ord(character) < 32 for character in email)
        ):
            raise AuthError("Enter your project account's email address first.")
        try:
            if self.profile.provider == "firebase":
                self.http.json(
                    "POST",
                    self._firebase_url("accounts:sendOobCode"),
                    body=self._tenant({"requestType": "PASSWORD_RESET", "email": email}),
                )
            else:
                self.http.json(
                    "POST",
                    self.profile.issuer + "/recover",
                    body={"email": email},
                    headers=self._supabase_headers(),
                )
        except UnknownAccount:
            # Do not reveal which email addresses are registered in a project.
            pass
        return "If this address has a recoverable account, your service will send a password reset email. Check your inbox and spam folder, then return here to sign in."

    def authenticate(self, email: str, password: str) -> Session | MfaChallenge:
        if (
            not isinstance(email, str)
            or not 3 <= len(email) <= 254
            or "@" not in email
            or any(character.isspace() for character in email)
        ):
            raise AuthError("Enter your account's email address.")
        if not isinstance(password, str) or not password or len(password) > 4096:
            raise AuthError("Enter your password. It is sent only to your chosen sign-in service.")
        if self.profile.provider == "firebase":
            response = self.http.json(
                "POST",
                self._firebase_url("accounts:signInWithPassword"),
                body=self._tenant(
                    {"email": email, "password": password, "returnSecureToken": True}
                ),
            )
            if response.get("mfaPendingCredential"):
                pending = _text(response["mfaPendingCredential"], 32768)
                factors = response.get("mfaInfo", [])
                if not isinstance(factors, list) or len(factors) > 16:
                    raise AuthError("The account's verification methods could not be read.")
                factor = next(
                    (item for item in factors if isinstance(item, dict) and "totpInfo" in item),
                    None,
                )
                if factor is None:
                    raise AuthError(
                        "This account requires browser or phone verification. Use your organisation's browser sign-in option; no session was saved."
                    )
                return MfaChallenge(
                    self.profile.binding, pending, _text(factor.get("mfaEnrollmentId"), 128)
                )
            return self._session(response)
        response = self.http.json(
            "POST",
            self.profile.issuer + "/token?grant_type=password",
            body={"email": email, "password": password},
            headers=self._supabase_headers(),
        )
        token = _text(response.get("access_token"), 32768)
        user, claims = self._verified_user(token)
        verified = [
            factor for factor in _factors(user, "factors") if factor.get("status") == "verified"
        ]
        if verified and claims.get("aal") != "aal2":
            factor = next((item for item in verified if item.get("factor_type") == "totp"), None)
            if factor is None:
                raise AuthError(
                    "This account requires browser or phone verification. Use your organisation's browser sign-in option; no session was saved."
                )
            factor_id = _text(factor.get("id"), 128)
            if not re.fullmatch(r"[0-9a-fA-F-]{36}", factor_id):
                raise AuthError("The verification method could not be read.")
            return MfaChallenge(
                self.profile.binding,
                "supabase",
                factor_id,
                token,
                _text(response.get("refresh_token"), 32768),
                subject=_text(claims["sub"], 255),
            )
        return self._session(response)

    def verify_mfa(self, challenge: MfaChallenge, code: str) -> Session:
        if (
            challenge.binding != self.profile.binding
            or challenge.consumed
            or challenge.attempts >= 5
            or time.monotonic() >= challenge.deadline
        ):
            raise AuthError("This verification attempt expired. Sign in again.")
        if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
            raise AuthError("Enter the six-digit code from your authenticator app.")
        challenge.attempts += 1
        if self.profile.provider == "firebase":
            response = self.http.json(
                "POST",
                self._firebase_url("accounts/mfaSignIn:finalize", version="v2"),
                body=self._tenant(
                    {
                        "mfaPendingCredential": challenge.pending,
                        "mfaEnrollmentId": challenge.factor_id,
                        "totpVerificationInfo": {"verificationCode": code},
                    }
                ),
            )
        else:
            root = self.profile.issuer + f"/factors/{challenge.factor_id}"
            headers = self._supabase_headers(challenge.access_token)
            created = self.http.json("POST", root + "/challenge", body={}, headers=headers)
            challenge_id = _text(created.get("id"), 128)
            response = self.http.json(
                "POST",
                root + "/verify",
                body={"challenge_id": challenge_id, "code": code},
                headers=headers,
            )
        session = self._session(response, require_mfa=True)
        if challenge.subject is not None and session.principal.subject != challenge.subject:
            challenge.consumed = True
            raise AuthError("Verification changed the account. Sign in again.")
        challenge.consumed = True
        return session

    def _verified_user(self, token: str) -> tuple[dict, dict]:
        token = _text(token, 32768)
        if self.profile.provider == "firebase":
            response = self.http.json(
                "POST", self._firebase_url("accounts:lookup"), body=self._tenant({"idToken": token})
            )
            users = response.get("users")
            if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict):
                raise AuthError("The project could not verify this account.")
            user = users[0]
        else:
            user = self.http.json(
                "GET", self.profile.issuer + "/user", headers=self._supabase_headers(token)
            )
        # The authenticated provider endpoint above, not this decoding step,
        # establishes token validity. These checks additionally bind its context.
        try:
            parts = token.split(".")
            if len(parts) != 3:
                raise ValueError("invalid token")
            claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
            if not isinstance(claims, dict):
                raise ValueError("invalid claims")
            now = int(time.time())
            subject = user.get("localId" if self.profile.provider == "firebase" else "id")
            audience = (
                self.profile.project if self.profile.provider == "firebase" else "authenticated"
            )
            if (
                claims.get("iss") != self.profile.issuer
                or claims.get("aud") != audience
                or claims.get("sub") != subject
                or not isinstance(subject, str)
                or not subject
            ):
                raise ValueError("wrong identity context")
            if (
                type(claims.get("exp")) is not int
                or type(claims.get("iat")) is not int
                or claims["exp"] <= now
                or claims["iat"] > now
            ):
                raise ValueError("expired identity")
            if self.profile.provider == "firebase":
                firebase = claims.get("firebase", {})
                if (
                    not isinstance(firebase, dict)
                    or firebase.get("tenant") != self.profile.tenant
                    or user.get("disabled") is True
                ):
                    raise ValueError("wrong tenant or disabled account")
                valid_since = user.get("validSince", "0")
                if (
                    not isinstance(valid_since, str)
                    or not valid_since.isdigit()
                    or len(valid_since) > 20
                    or type(claims.get("auth_time")) is not int
                    or claims["auth_time"] < int(valid_since)
                    or claims["auth_time"] > now
                ):
                    raise ValueError("revoked identity")
            return user, claims
        except (ValueError, TypeError, KeyError):
            raise AuthError(
                "The project returned an identity that could not be verified for this connection."
            ) from None

    def verify(
        self,
        token: str,
        nonce: str = "project",
        access_token: str | None = None,
        *,
        refresh: bool = False,
    ) -> Principal:
        user, claims = self._verified_user(token)
        if self.profile.provider == "firebase":
            if _factors(user, "mfaInfo") and not claims.get("firebase", {}).get(
                "sign_in_second_factor"
            ):
                raise AuthError(
                    "Complete your account's second verification step before continuing."
                )
            verified_email = user.get("emailVerified") is True
            display_name = user.get("displayName") or "Project account"
        else:
            if (
                any(
                    isinstance(factor, dict) and factor.get("status") == "verified"
                    for factor in _factors(user, "factors")
                )
                and claims.get("aal") != "aal2"
            ):
                raise AuthError(
                    "Complete your account's second verification step before continuing."
                )
            verified_email = bool(user.get("email_confirmed_at"))
            metadata = user.get("user_metadata", {})
            display_name = (
                metadata.get("full_name") or "Project account"
                if isinstance(metadata, dict)
                else "Project account"
            )
        return Principal(
            self.profile.issuer,
            _text(claims["sub"], 255),
            _text(display_name),
            _text(user["email"]) if verified_email and user.get("email") else None,
            claims["exp"],
            self.profile.tenant,
        )

    def _session(self, response: dict, *, require_mfa: bool = False) -> Session:
        token = _text(
            response.get("idToken") or response.get("id_token") or response.get("access_token"),
            32768,
        )
        principal = self.verify(token)
        if require_mfa:
            _, claims = self._verified_user(token)
            complete = (
                claims.get("firebase", {}).get("sign_in_second_factor")
                if self.profile.provider == "firebase"
                else claims.get("aal") == "aal2"
            )
            if not complete:
                raise AuthError(
                    "The second verification step did not complete. No session was saved."
                )
        refresh = _text(response.get("refreshToken") or response.get("refresh_token"), 32768)
        return Session(self.profile.binding, token, token, refresh, "project", principal)

    def revoke(self, session: Session) -> str:
        if session.binding != self.profile.binding:
            raise AuthError("These credentials belong to a different connection.")
        if self.profile.provider == "firebase":
            # Firebase remote revocation requires an administrator. A desktop
            # public client must never request privileged service-account keys.
            return "not_supported"
        self.http.json(
            "POST",
            self.profile.issuer + "/logout?scope=local",
            headers=self._supabase_headers(session.access_token),
            allow_empty=True,
        )
        return "requested"

    def refresh(self, previous: Session) -> Session:
        if previous.binding != self.profile.binding or not previous.refresh_token:
            raise AuthError("Sign in again for this project.")
        if self.profile.provider == "firebase":
            response = self.http.json(
                "POST",
                "https://securetoken.googleapis.com/v1/token?"
                + urlencode({"key": self.profile.public_key}),
                data={"grant_type": "refresh_token", "refresh_token": previous.refresh_token},
            )
        else:
            response = self.http.json(
                "POST",
                self.profile.issuer + "/token?grant_type=refresh_token",
                body={"refresh_token": previous.refresh_token},
                headers=self._supabase_headers(),
            )
        session = self._session(response)
        if session.principal.account_id != previous.principal.account_id:
            raise AuthError("Refresh changed the project account. Sign in again.")
        return session
