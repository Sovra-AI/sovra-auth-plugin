"""Stateless resource-side verification. No desktop or global signed-in session."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

import anyio
from joserfc import jwt
from joserfc.errors import JoseError
from starlette.applications import Starlette
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .config import AuthError, Profile, principal_id
from .oidc import Oidc, _text


@dataclass(frozen=True)
class ResourcePolicy:
    audience: str
    required_scopes: frozenset[str] = frozenset()
    allowed_subjects: frozenset[str] | None = None

    def validate(self, profile: Profile) -> None:
        _text(self.audience)
        if self.audience == profile.client_id:
            raise AuthError(
                "The API audience must differ from the desktop client ID; ID tokens are not API credentials."
            )


class ResourceVerifier:
    def __init__(self, profile: Profile, policy: ResourcePolicy, provider: Oidc | None = None):
        policy.validate(profile)
        self.profile, self.policy = profile, policy
        self.provider = provider or Oidc(profile)
        self._lock = threading.Lock()
        self._updated = 0.0

    def verify(self, token: str) -> dict:
        if not token or len(token) > 32768:
            raise AuthError("A valid access token is required.")
        with self._lock:
            if time.monotonic() - self._updated > 300 or self.provider.keys is None:
                self.provider.discover()
                self._updated = time.monotonic()
            keys = self.provider.keys
        try:
            try:
                decoded = jwt.decode(token, keys, algorithms=self.profile.algorithms)
            except JoseError:
                # Refresh at most once per 30 seconds for provider key rotation;
                # invalid tokens cannot cause one JWKS request per caller.
                with self._lock:
                    if time.monotonic() - self._updated > 30:
                        self.provider.load_keys()
                        self._updated = time.monotonic()
                    keys = self.provider.keys
                decoded = jwt.decode(token, keys, algorithms=self.profile.algorithms)
            claims = decoded.claims
            jwt.JWTClaimsRegistry(
                iss={"essential": True, "value": self.profile.issuer},
                aud={"essential": True, "value": self.policy.audience},
                sub={"essential": True},
                exp={"essential": True},
                iat={"essential": True},
            ).validate(claims)
            if (
                "nonce" in claims
                or type(claims["exp"]) is not int
                or type(claims["iat"]) is not int
            ):
                raise AuthError("A resource access token is required.")
            subject = _text(claims["sub"], 255)
            scope = claims.get("scope", "")
            if not isinstance(scope, str) or not self.policy.required_scopes <= set(scope.split()):
                raise AuthError("The access token does not grant the required scopes.")
            if (
                self.policy.allowed_subjects is not None
                and subject not in self.policy.allowed_subjects
            ):
                raise AuthError("This account is not allowed to use this service.")
            return {
                "kind": "human",
                "issuer": self.profile.issuer,
                "subject": subject,
                "account_id": principal_id(self.profile.issuer, subject),
                "expires_at": claims["exp"],
            }
        except (JoseError, ValueError, TypeError, KeyError):
            raise AuthError("The access token could not be verified.") from None

    def close(self) -> None:
        self.provider.close()


def application(verifier, *, allowed_hosts: list[str]) -> Starlette:
    if not allowed_hosts or "*" in allowed_hosts:
        raise AuthError("Configure explicit service hostnames.")

    async def health(_: Request):
        return JSONResponse({"status": "ok"})

    async def identity(request: Request):
        header = request.headers.get("authorization", "")
        if not header.startswith("Bearer ") or len(header) > 32775:
            return JSONResponse(
                {"error": "Bearer access token required."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
            )
        try:
            principal = await anyio.to_thread.run_sync(verifier.verify, header[7:])
        except AuthError:
            return JSONResponse(
                {"error": "Access denied."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
            )
        return JSONResponse(principal, headers={"Cache-Control": "no-store"})

    app = Starlette(routes=[Route("/healthz", health), Route("/v1/identity", identity)])
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)
    return app
