"""Public project configuration for Supabase Auth and Firebase/Identity Platform.

These services authenticate project users with different APIs from OIDC public
clients. The project key identifies an application; it is never a human identity.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from .config import AuthError, Profile, endpoint


@dataclass(frozen=True, repr=False)
class ProjectProfile:
    provider: str
    public_key: str
    project: str
    tenant: str | None = None
    name: str = "work"

    def __repr__(self) -> str:
        return f"ProjectProfile(provider={self.provider!r}, <connection details redacted>)"

    def __post_init__(self):
        if not isinstance(self.provider, str) or self.provider not in {
            "supabase_project",
            "firebase",
        }:
            raise AuthError("Choose Supabase project users or Firebase / Identity Platform users.")
        if not all(isinstance(value, str) for value in (self.public_key, self.project, self.name)):
            raise AuthError("Enter the public project details as text.")
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", self.name):
            raise AuthError("Choose a valid connection name.")
        if self.tenant is not None and (
            not isinstance(self.tenant, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", self.tenant)
        ):
            raise AuthError(
                "Copy the Identity Platform tenant ID, or leave it empty for the default project."
            )
        if self.provider == "firebase":
            if not re.fullmatch(r"[a-z][a-z0-9-]{4,61}[a-z0-9]", self.project):
                raise AuthError(
                    "Copy the Firebase project ID, not its display name or project number."
                )
            if not re.fullmatch(r"AIza[A-Za-z0-9_-]{35}", self.public_key):
                raise AuthError(
                    "Copy the project's public Web API Key. Do not upload service-account credentials."
                )
        else:
            endpoint(self.project, loopback=self.local_docker)
            parts = urlsplit(self.project)
            if parts.path not in {"", "/"} or parts.query or self.tenant is not None:
                raise AuthError("Use the Supabase project URL without a path, query or tenant.")
            if self.public_key.startswith("sb_publishable_"):
                if not re.fullmatch(r"sb_publishable_[A-Za-z0-9_-]{10,256}", self.public_key):
                    raise AuthError("Copy the complete Supabase publishable key.")
            else:
                # Legacy anon keys are public. Decoding here only rejects an
                # obvious privileged key; the server must still validate the key.
                try:
                    if len(self.public_key) > 2048 or not re.fullmatch(
                        r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", self.public_key
                    ):
                        raise ValueError("invalid key")
                    payload = self.public_key.split(".")[1]
                    claims = json.loads(
                        base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
                    )
                    if not isinstance(claims, dict) or claims.get("role") != "anon":
                        raise ValueError("not public")
                except (ValueError, TypeError):
                    raise AuthError(
                        "Use the Supabase publishable key or legacy anon key, never a secret or service-role key."
                    ) from None

    @property
    def local_docker(self) -> bool:
        # Only literal loopback addresses opt into the local Docker transport.
        # DNS names and LAN servers continue to require HTTPS.
        try:
            parts = urlsplit(self.project)
            return (
                self.provider == "supabase_project"
                and parts.scheme == "http"
                and parts.hostname in {"127.0.0.1", "::1"}
            )
        except ValueError:
            return False

    @property
    def issuer(self) -> str:
        if self.provider == "firebase":
            return f"https://securetoken.google.com/{self.project}"
        return self.project.rstrip("/") + "/auth/v1"

    @property
    def binding(self) -> str:
        return hashlib.sha256(
            json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def transport_profile(self) -> Profile:
        # API keys are supplied only in the adapter's provider-specific headers
        # or required query. The transport uses this object solely for URL policy.
        return Profile(self.name, self.issuer, "project-users", allow_loopback=self.local_docker)
