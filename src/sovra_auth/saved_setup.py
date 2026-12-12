"""Remember public native setup separately from credentials and authentication state."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from filelock import FileLock, Timeout
from platformdirs import user_config_path

from .config import AuthError
from .project_config import ProjectProfile
from .providers import provider_profile
from .vault import secure_directory

FIELDS = frozenset({"provider", "client_id", "address", "tenant", "cloud", "name"})


def checked_setup(value: object) -> dict:
    if (
        not isinstance(value, dict)
        or not {"provider", "client_id"} <= set(value)
        or not set(value) <= FIELDS
        or any(not isinstance(item, str) or len(item) > 2048 for item in value.values())
    ):
        raise AuthError("The saved connection details are invalid. Enter them again.")
    connection_profile(value)
    return dict(value)


def connection_profile(setup: dict):
    if setup["provider"] in {"supabase_project", "firebase"}:
        return ProjectProfile(
            provider=setup["provider"],
            public_key=setup["client_id"],
            project=setup.get("address", ""),
            tenant=setup.get("tenant") or None,
            name=setup.get("name", "work"),
        )
    return provider_profile(**setup)


class SavedSetup:
    def __init__(self, directory: Path | None = None):
        self.directory = secure_directory(
            directory or user_config_path("sovra-auth", appauthor=False)
        )
        self.path = self.directory / "native-connection.json"

    def load(self) -> dict | None:
        try:
            with FileLock(self.directory / "native-connection.lock", timeout=5, mode=0o600):
                if self.path.is_symlink():
                    raise AuthError("The saved connection must be a regular file.")
                try:
                    with self.path.open("rb") as source:
                        raw = source.read(16385)
                except FileNotFoundError:
                    return None
                if len(raw) > 16384:
                    raise AuthError("The saved connection details are too large. Enter them again.")
                data = json.loads(raw)
                if (
                    not isinstance(data, dict)
                    or set(data) != {"version", "setup"}
                    or type(data["version"]) is not int
                    or data["version"] != 1
                ):
                    raise AuthError("The saved connection format is unsupported. Enter it again.")
                return checked_setup(data["setup"])
        except (OSError, ValueError, Timeout):
            raise AuthError(
                "The saved connection could not be read. Your current choices are unchanged."
            ) from None

    def save(self, setup: dict) -> None:
        value = checked_setup(setup)
        payload = json.dumps({"version": 1, "setup": value}, sort_keys=True).encode()
        if len(payload) > 16384:
            raise AuthError("The connection details are too large to remember.")
        temporary: str | None = None
        try:
            with FileLock(self.directory / "native-connection.lock", timeout=5, mode=0o600):
                if self.path.is_symlink():
                    raise AuthError("The saved connection must be a regular file.")
                descriptor, temporary = tempfile.mkstemp(
                    prefix="native-", suffix=".tmp", dir=self.directory
                )
                with os.fdopen(descriptor, "wb") as output:
                    output.write(payload)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, self.path)
                temporary = None
        except (OSError, Timeout):
            raise AuthError(
                "Your connection details could not be remembered. Check available disk space and retry."
            ) from None
        finally:
            if temporary is not None:
                Path(temporary).unlink(missing_ok=True)
