"""Credential lifecycle shared by CLI and Kubernetes; never by model tool output."""

from __future__ import annotations

import time

from filelock import Timeout

from . import browser
from .config import AuthError, Profile
from .http import InvalidGrant
from .oidc import Oidc, Session
from .project_auth import MfaChallenge, ProjectAuth
from .project_config import ProjectProfile
from .vault import Vault


class Sessions:
    def __init__(
        self,
        profile: Profile | ProjectProfile,
        vault: Vault | None = None,
        provider: Oidc | ProjectAuth | None = None,
    ):
        self.profile = profile
        self.vault = vault or Vault()
        self.provider = provider or (
            ProjectAuth(profile) if isinstance(profile, ProjectProfile) else Oidc(profile)
        )

    def close(self) -> None:
        self.provider.close()

    def login(self, **kwargs) -> Session:
        try:
            with self.vault.lock(self.profile):
                # The lock also prevents parallel login from replacing a refresh
                # result. A second process waits or fails with an actionable message.
                session = browser.login(self.provider, **kwargs)
                if kwargs.get("cancel") is not None and kwargs["cancel"].is_set():
                    raise AuthError("Sign-in was cancelled; the credentials were not saved.")
                self.vault.save(self.profile, session)
                return session
        except Timeout:
            raise AuthError(
                "Another sign-in is running for this profile. Finish it and retry."
            ) from None

    def login_project(
        self, email: str, password: str, *, request_code=None, cancel=None
    ) -> Session:
        """Only trusted native controls may supply passwords and verification codes.

        Pending challenges stay in this process, outside the credential store.
        Cancellation or failed verification preserves any previous saved session.
        """
        if not isinstance(self.provider, ProjectAuth):
            raise AuthError("This connection uses browser sign-in.")

        def check_cancel():
            if cancel is not None and cancel.is_set():
                raise AuthError("Sign-in was cancelled; the credentials were not saved.")

        try:
            with self.vault.lock(self.profile):
                check_cancel()
                result = self.provider.authenticate(email, password)
                check_cancel()
                if isinstance(result, MfaChallenge):
                    if request_code is None:
                        raise AuthError("Complete the second verification step to sign in.")
                    code = request_code()
                    check_cancel()
                    result = self.provider.verify_mfa(result, code)
                check_cancel()
                self.vault.save(self.profile, result)
                return result
        except Timeout:
            raise AuthError("Another sign-in is running. Finish it and retry.") from None

    def current(self) -> Session:
        try:
            with self.vault.lock(self.profile):
                session = self.vault.load(self.profile)
                if session is None:
                    raise AuthError(
                        "No saved sign-in was found for this connection. Sign in first."
                    )
                self.provider.discover()
                if session.principal.expires_at <= int(time.time()) + 30:
                    try:
                        session = self.provider.refresh(session)
                    except InvalidGrant:
                        self.vault.delete(self.profile)
                        raise
                    self.vault.save(self.profile, session)
                try:
                    session.principal = self.provider.verify(
                        session.id_token, session.nonce, session.access_token, refresh=True
                    )
                except InvalidGrant:
                    self.vault.delete(self.profile)
                    raise
                return session
        except Timeout:
            raise AuthError("Another sign-in or refresh is running. Retry shortly.") from None

    def discard(self, attempt: Session) -> bool:
        """Clean up only this attempt, never a newer login to the same profile."""
        if attempt.binding != self.profile.binding:
            raise AuthError("The cancelled sign-in belongs to another connection.")
        try:
            with self.vault.lock(self.profile):
                current = self.vault.load(self.profile)
                if current != attempt:
                    return False
                self.vault.delete(self.profile)
                # Keep later logins serialized while revoking this attempt.
                # A network failure must not undo successful local removal.
                try:
                    self.provider.revoke(attempt)
                except AuthError:
                    pass
                return True
        except Timeout:
            raise AuthError(
                "The cancelled sign-in could not be cleared yet. Use Remove saved sign-in after the other attempt finishes."
            ) from None

    def logout(self) -> dict:
        try:
            with self.vault.lock(self.profile):
                try:
                    session = self.vault.load(self.profile)
                except AuthError:
                    session = None
                self.vault.delete(self.profile)
        except Timeout:
            raise AuthError("Another sign-in is running. Cancel it, then retry logout.") from None
        revoked = "not_supported"
        if session:
            try:
                revoked = self.provider.revoke(session)
            except AuthError:
                revoked = "unconfirmed"
        return {
            "signed_out": True,
            "remote_revocation": revoked,
            "message": "Local credentials removed. Your provider browser session may still be active. Remote revocation status is reported separately.",
        }
