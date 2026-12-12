"""Public configuration: no credentials, implicit providers, or arbitrary commands."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit


class AuthError(Exception):
    """A safe, actionable message; never wrap upstream token-bearing diagnostics."""


def endpoint(value: str, *, loopback: bool = False) -> str:
    if not isinstance(value, str) or len(value) > 2048 or any(c.isspace() for c in value):
        raise AuthError("Enter a valid HTTPS address.")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise AuthError("Enter a valid server address and port.") from None
    local = parts.hostname in {"127.0.0.1", "::1", "localhost"}
    if (
        not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or "#" in value
        or port == 0
        or (parts.scheme != "https" and not (loopback and local and parts.scheme == "http"))
    ):
        raise AuthError(
            "Use HTTPS without credentials or fragments; loopback development is opt-in."
        )
    return value


@dataclass(frozen=True)
class Profile:
    name: str
    issuer: str
    client_id: str
    callback_port: int = 45876
    scopes: tuple[str, ...] = ("openid", "profile", "email")
    cluster_url: str | None = None
    allow_loopback: bool = False
    algorithms: tuple[str, ...] = ("RS256", "ES256")

    def __post_init__(self) -> None:
        if (
            type(self.allow_loopback) is not bool
            or not isinstance(self.scopes, tuple)
            or not isinstance(self.algorithms, tuple)
        ):
            raise AuthError("Use a boolean loopback option and lists of scopes and algorithms.")
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", self.name):
            raise AuthError("Use a profile name of up to 32 lowercase letters, numbers or hyphens.")
        endpoint(self.issuer, loopback=self.allow_loopback)
        if "?" in self.issuer or self.issuer.endswith("/"):
            raise AuthError("Use the exact issuer, without a query or trailing slash.")
        if (
            not self.client_id
            or len(self.client_id) > 512
            or any(ord(c) < 33 or ord(c) == 127 for c in self.client_id)
        ):
            raise AuthError("Enter the registered public client ID, not a secret.")
        if type(self.callback_port) is not int or not 0 <= self.callback_port <= 65535:
            raise AuthError("The callback port must be between 0 and 65535.")
        if (
            "openid" not in self.scopes
            or len(self.scopes) > 16
            or any(not re.fullmatch(r"[A-Za-z0-9:_./-]{1,128}", scope) for scope in self.scopes)
        ):
            raise AuthError("Use a bounded list of scopes including openid.")
        if not self.algorithms or not set(self.algorithms) <= {"RS256", "ES256", "ES384", "EdDSA"}:
            raise AuthError("Only approved asymmetric signing algorithms are supported.")
        if self.cluster_url:
            endpoint(self.cluster_url, loopback=self.allow_loopback)
            if "?" in self.cluster_url:
                raise AuthError("The cluster URL cannot contain a query.")

    @property
    def binding(self) -> str:
        """Changing any trust setting invalidates reuse of stored credentials."""
        encoded = json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()

    @classmethod
    def load(cls, path: Path) -> Profile:
        try:
            with path.open("rb") as source:
                raw = source.read(16385)
            if len(raw) > 16384:
                raise ValueError("oversized")
            data = json.loads(raw)
            if "scopes" in data:
                data["scopes"] = tuple(data["scopes"])
            if "algorithms" in data:
                data["algorithms"] = tuple(data["algorithms"])
            return cls(**data)
        except (OSError, ValueError, TypeError, KeyError):
            raise AuthError(
                "The profile could not be read. Check its path and public settings."
            ) from None


def principal_id(issuer: str, subject: str, tenant: str | None = None) -> str:
    """No email matching or ambiguous concatenation across issuers."""
    identity = [issuer, subject] if tenant is None else [issuer, tenant, subject]
    return hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
