"""Native public-client OIDC. JOSE cryptography and standard claims use joserfc."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

from .config import AuthError, Profile, principal_id
from .http import Http


def _text(value: object, maximum: int = 512) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise AuthError("The provider returned invalid identity data.")
    return value


@dataclass(frozen=True)
class Principal:
    issuer: str
    subject: str
    display_name: str
    email: str | None
    expires_at: int
    tenant: str | None = None

    @property
    def account_id(self) -> str:
        return principal_id(self.issuer, self.subject, self.tenant)

    def public(self) -> dict:
        return {
            "mode": "server",
            "account_id": self.account_id,
            "issuer": self.issuer,
            "display_name": self.display_name,
            "email": self.email,
            "expires_at": self.expires_at,
            "tenant": self.tenant,
        }


@dataclass(repr=False)
class Session:
    binding: str
    id_token: str
    access_token: str
    refresh_token: str | None
    nonce: str
    principal: Principal

    def __repr__(self) -> str:
        return "Session(<credentials redacted>)"


@dataclass(repr=False)
class Attempt:
    redirect_uri: str
    state: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    nonce: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    verifier: str = field(default_factory=lambda: secrets.token_urlsafe(48))
    deadline: float = field(default_factory=lambda: time.monotonic() + 300)
    consumed: bool = False
    redeemed: bool = False

    def __repr__(self) -> str:
        return "Attempt(<authorization data redacted>)"

    def code(self, target: str) -> str | None:
        if self.consumed or time.monotonic() >= self.deadline:
            raise AuthError("This sign-in attempt expired. Start again.")
        parsed = urlsplit(target)
        expected = urlsplit(self.redirect_uri)
        if parsed.scheme or parsed.netloc or parsed.path != expected.path or len(target) > 8192:
            return None
        try:
            params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=16)
        except ValueError:
            return None
        if any(len(values) != 1 for values in params.values()):
            return None
        state = params.get("state", [""])[0]
        if not hmac.compare_digest(state.encode(), self.state.encode()):
            return None
        if "error" in params:
            self.consumed = True
            raise AuthError("Sign-in was declined. You can try again or use local mode.")
        code = params.get("code", [""])[0]
        if not code or len(code) > 4096:
            return None
        self.consumed = True
        return code


class Oidc:
    def __init__(self, profile: Profile, http: Http | None = None):
        self.profile = profile
        self.http = http or Http(profile)
        self.metadata: dict = {}
        self.keys: KeySet | None = None

    def close(self) -> None:
        self.http.close()

    def revoke(self, session: Session) -> str:
        self.discover()
        endpoint = self.metadata.get("revocation_endpoint")
        if not endpoint:
            return "not_supported"
        self.http.json(
            "POST",
            endpoint,
            allow_empty=True,
            data={
                "client_id": self.profile.client_id,
                "token": session.refresh_token or session.access_token,
                "token_type_hint": "refresh_token" if session.refresh_token else "access_token",
            },
        )
        return "requested"

    def discover(self) -> None:
        metadata = self.http.json("GET", self.profile.issuer + "/.well-known/openid-configuration")
        if metadata.get("issuer") != self.profile.issuer:
            raise AuthError("The discovery issuer does not match the configured server.")
        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            self.http.checked_url(_text(metadata.get(name), 2048))
        methods = metadata.get("code_challenge_methods_supported")
        if methods is not None and "S256" not in methods:
            raise AuthError("The provider does not support S256 PKCE.")
        self.metadata = metadata
        self.load_keys()

    def load_keys(self) -> None:
        document = self.http.json("GET", self.metadata["jwks_uri"])
        keys = document.get("keys")
        if not isinstance(keys, list) or not 1 <= len(keys) <= 32:
            raise AuthError("The provider returned an invalid key set.")
        if any(not isinstance(key, dict) or key.get("kty") == "oct" or "d" in key for key in keys):
            raise AuthError("The provider must publish public asymmetric signing keys.")
        try:
            for key in keys:
                if key.get("kty") == "RSA":
                    modulus = key.get("n", "")
                    size = int.from_bytes(
                        base64.urlsafe_b64decode(modulus + "=" * (-len(modulus) % 4)), "big"
                    ).bit_length()
                    if size < 2048:
                        raise AuthError("RSA signing keys must be at least 2048 bits.")
            self.keys = KeySet.import_key_set(document)
        except (ValueError, JoseError, KeyError, TypeError):
            raise AuthError("The provider signing keys could not be verified.") from None

    def authorization_url(self, attempt: Attempt) -> str:
        if not self.metadata:
            self.discover()
        endpoint = urlsplit(self.metadata["authorization_endpoint"])
        # Avoid ambiguous duplicate OAuth parameters in discovered endpoints.
        if endpoint.query:
            raise AuthError("The authorization endpoint must not contain a query.")
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(attempt.verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.profile.client_id,
                "redirect_uri": attempt.redirect_uri,
                "scope": " ".join(self.profile.scopes),
                "state": attempt.state,
                "nonce": attempt.nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return urlunsplit((endpoint.scheme, endpoint.netloc, endpoint.path, query, ""))

    def verify(
        self, token: str, nonce: str, access_token: str | None = None, *, refresh: bool = False
    ) -> Principal:
        if not isinstance(token, str) or len(token) > 32768 or self.keys is None:
            raise AuthError("The server did not return a usable identity token.")
        try:
            decoded = jwt.decode(token, self.keys, algorithms=self.profile.algorithms)
            claims = decoded.claims
            jwt.JWTClaimsRegistry(
                leeway=0,
                iss={"essential": True, "value": self.profile.issuer},
                aud={"essential": True, "value": self.profile.client_id},
                sub={"essential": True},
                exp={"essential": True},
                iat={"essential": True},
                nonce={"essential": not refresh, "value": nonce},
            ).validate(claims)
            if type(claims["exp"]) is not int or type(claims["iat"]) is not int:
                raise AuthError("The identity token has invalid timestamps.")
            audience = claims["aud"]
            if not isinstance(audience, (str, list)) or (
                isinstance(audience, list) and not all(isinstance(aud, str) for aud in audience)
            ):
                raise AuthError("The identity token has an invalid audience.")
            if claims.get("azp", self.profile.client_id) != self.profile.client_id or (
                isinstance(audience, list) and len(audience) > 1 and "azp" not in claims
            ):
                raise AuthError("The identity token is intended for a different client.")
            if "at_hash" in claims:
                if not access_token:
                    raise AuthError("The access token is missing.")
                algorithm = decoded.header["alg"]
                digest_name = {
                    "RS256": "sha256",
                    "ES256": "sha256",
                    "ES384": "sha384",
                    "EdDSA": "sha512",
                }[algorithm]
                digest = hashlib.new(digest_name, access_token.encode()).digest()
                expected = (
                    base64.urlsafe_b64encode(digest[: len(digest) // 2]).rstrip(b"=").decode()
                )
                if not hmac.compare_digest(expected, _text(claims["at_hash"])):
                    raise AuthError("The access token does not match this identity.")
            return Principal(
                issuer=self.profile.issuer,
                subject=_text(claims["sub"], 255),
                display_name=_text(claims.get("name") or "Server account"),
                email=_text(claims["email"])
                if claims.get("email_verified") is True and claims.get("email")
                else None,
                expires_at=claims["exp"],
            )
        except (JoseError, ValueError, KeyError, TypeError):
            raise AuthError("The server identity could not be verified. Sign in again.") from None

    def exchange(self, attempt: Attempt, code: str) -> Session:
        if not attempt.consumed or attempt.redeemed or time.monotonic() >= attempt.deadline:
            raise AuthError("The sign-in attempt is not valid.")
        attempt.redeemed = True
        response = self.http.json(
            "POST",
            self.metadata["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "client_id": self.profile.client_id,
                "redirect_uri": attempt.redirect_uri,
                "code": code,
                "code_verifier": attempt.verifier,
            },
        )
        return self.session(response, attempt.nonce)

    def session(self, response: dict, nonce: str, previous: Session | None = None) -> Session:
        if (
            not isinstance(response.get("token_type"), str)
            or response["token_type"].lower() != "bearer"
        ):
            raise AuthError("The provider returned an unsupported token type.")
        id_token = _text(response.get("id_token"), 32768)
        access = _text(response.get("access_token"), 32768)
        refresh = response.get("refresh_token")
        if refresh is not None:
            refresh = _text(refresh, 32768)
        principal = self.verify(id_token, nonce, access, refresh=previous is not None)
        if previous and principal.account_id != previous.principal.account_id:
            raise AuthError("Refresh changed the signed-in account. Sign in again.")
        return Session(
            self.profile.binding,
            id_token,
            access,
            refresh or (previous.refresh_token if previous else None),
            nonce,
            principal,
        )

    def refresh(self, previous: Session) -> Session:
        if previous.binding != self.profile.binding or not previous.refresh_token:
            raise AuthError("Sign in again for this profile.")
        if not self.metadata:
            self.discover()
        response = self.http.json(
            "POST",
            self.metadata["token_endpoint"],
            data={
                "grant_type": "refresh_token",
                "client_id": self.profile.client_id,
                "refresh_token": previous.refresh_token,
            },
        )
        # A Kubernetes credential needs a fresh ID token. Providers omitting it
        # require a new browser login; never extend an expired identity locally.
        return self.session(response, previous.nonce, previous)
