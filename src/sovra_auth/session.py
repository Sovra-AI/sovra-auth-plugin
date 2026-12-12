"""Credential lifecycle shared by CLI and Kubernetes; never by model tool output."""

from __future__ import annotations

import time

from filelock import Timeout

from . import browser
from .config import AuthError, Profile
from .http import InvalidGrant
from .oidc import Oidc, Session
from .vault import Vault


class Sessions:
    def __init__(self, profile: Profile, vault: Vault | None = None, provider: Oidc | None = None):
        self.profile = profile
        self.vault = vault or Vault()
        self.provider = provider or Oidc(profile)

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

    def current(self) -> Session:
        try:
            with self.vault.lock(self.profile):
                session = self.vault.load(self.profile)
                if session is None:
                    raise AuthError("You are not signed in to this profile. Run login first.")
                self.provider.discover()
                if session.principal.expires_at <= int(time.time()) + 30:
                    try:
                        session = self.provider.refresh(session)
                    except InvalidGrant:
                        self.vault.delete(self.profile)
                        raise
                    self.vault.save(self.profile, session)
                session.principal = self.provider.verify(
                    session.id_token, session.nonce, session.access_token, refresh=True
                )
                return session
        except Timeout:
            raise AuthError("Another sign-in or refresh is running. Retry shortly.") from None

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
                self.provider.discover()
                endpoint = self.provider.metadata.get("revocation_endpoint")
                if endpoint:
                    self.provider.http.json(
                        "POST",
                        endpoint,
                        allow_empty=True,
                        data={
                            "client_id": self.profile.client_id,
                            "token": session.refresh_token or session.access_token,
                            "token_type_hint": "refresh_token"
                            if session.refresh_token
                            else "access_token",
                        },
                    )
                    revoked = "requested"
            except AuthError:
                revoked = "unconfirmed"
        return {
            "signed_out": True,
            "remote_revocation": revoked,
            "message": "Local credentials removed. Your provider browser session may still be active. Remote revocation status is reported separately.",
        }
