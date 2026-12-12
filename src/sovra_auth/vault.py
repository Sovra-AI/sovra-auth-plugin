"""OS-keychain credentials, bound to a full profile and serialized across processes."""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path

import keyring
from filelock import FileLock
from platformdirs import user_state_path

from .config import AuthError, Profile
from .oidc import Principal, Session

SERVICE = "io.sovra.auth.v1"
_APPROVED = {
    "keyring.backends.macOS",
    "keyring.backends.Windows",
    "keyring.backends.SecretService",
    "keyring.backends.kwallet",
}


def secure_directory(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise AuthError("The authentication state directory must not be a symbolic link.")
    if os.name == "posix":
        if path.stat().st_uid != os.getuid():
            raise AuthError("The authentication state directory belongs to another user.")
        path.chmod(0o700)
    return path


class Vault:
    def __init__(self, backend=None, directory: Path | None = None):
        if backend is None:
            chosen = keyring.get_keyring()
            candidates = getattr(chosen, "backends", [chosen])
            backend = next(
                (candidate for candidate in candidates if type(candidate).__module__ in _APPROVED),
                None,
            )
            if backend is None:
                raise AuthError(
                    "An OS credential store is unavailable. Enable Keychain, Windows Credential Manager or Secret Service; no plaintext fallback is used."
                )
        self.backend = backend
        self.directory = secure_directory(
            directory or user_state_path("sovra-auth", appauthor=False)
        )

    def lock(self, profile: Profile) -> FileLock:
        return FileLock(self.directory / f"{profile.binding}.lock", timeout=30, mode=0o600)

    def load(self, profile: Profile) -> Session | None:
        try:
            raw = self.backend.get_password(SERVICE, profile.binding)
            if raw is None:
                return None
            if len(raw) > 262144:
                raise ValueError("oversized")
            saved = json.loads(raw)
            saved["principal"] = Principal(**saved["principal"])
            session = Session(**saved)
            if session.binding != profile.binding or type(session.principal.expires_at) is not int:
                raise ValueError("binding or expiry mismatch")
            for value in (session.id_token, session.access_token, session.nonce):
                if not isinstance(value, str) or not value or len(value) > 32768:
                    raise ValueError("invalid credential")
            if session.refresh_token is not None and (
                not isinstance(session.refresh_token, str) or len(session.refresh_token) > 32768
            ):
                raise ValueError("invalid refresh credential")
            return session
        except Exception:
            raise AuthError(
                "The saved credentials could not be opened. Unlock your OS credential store or sign out and retry."
            ) from None

    def save(self, profile: Profile, session: Session) -> None:
        if session.binding != profile.binding:
            raise AuthError("These credentials belong to a different profile.")
        try:
            self.backend.set_password(SERVICE, profile.binding, json.dumps(asdict(session)))
        except Exception:
            raise AuthError(
                "The OS credential store could not save this sign-in. Nothing was written to a plaintext file."
            ) from None

    def delete(self, profile: Profile) -> None:
        try:
            if self.backend.get_password(SERVICE, profile.binding) is not None:
                self.backend.delete_password(SERVICE, profile.binding)
        except Exception:
            raise AuthError(
                "The OS credential store could not remove this sign-in. Unlock it and retry logout."
            ) from None
