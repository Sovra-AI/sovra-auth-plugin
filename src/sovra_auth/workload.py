"""Kubernetes workload verification uses TokenReview, including object revocation."""

from __future__ import annotations

import json
import ssl
import time
from pathlib import Path

import httpx

from .config import AuthError, endpoint, principal_id


def projected_token(path: Path) -> str:
    """Read on every use so kubelet's atomic projected-volume rotation takes effect."""
    try:
        with path.open("r", encoding="ascii") as stream:
            token = stream.read(32769).strip()
        if not token or len(token) > 32768 or any(c.isspace() for c in token):
            raise ValueError("invalid token")
        return token
    except (OSError, ValueError, UnicodeError):
        raise AuthError("The projected workload credential is unavailable.") from None


class TokenReviewVerifier:
    def __init__(
        self,
        *,
        api_server: str,
        ca_file: Path,
        reviewer_token: Path,
        audience: str,
        allowed_accounts: frozenset[str],
        client=None,
    ):
        endpoint(api_server)
        if "?" in api_server or not audience or not allowed_accounts:
            raise AuthError("Configure a cluster, audience and explicit service-account allowlist.")
        if any(
            not account.startswith("system:serviceaccount:") or len(account.split(":")) != 4
            for account in allowed_accounts
        ):
            raise AuthError(
                "Use service-account identities in system:serviceaccount:namespace:name form."
            )
        self.api_server = api_server.rstrip("/")
        self.reviewer_token, self.audience, self.allowed_accounts = (
            reviewer_token,
            audience,
            allowed_accounts,
        )
        self.client = client or httpx.Client(
            verify=ssl.create_default_context(cafile=str(ca_file)),
            timeout=10,
            follow_redirects=False,
            trust_env=False,
        )

    def verify(self, token: str) -> dict:
        if not token or len(token) > 32768:
            raise AuthError("A valid workload token is required.")
        reviewer = projected_token(self.reviewer_token)
        try:
            with self.client.stream(
                "POST",
                self.api_server + "/apis/authentication.k8s.io/v1/tokenreviews",
                headers={"Authorization": "Bearer " + reviewer},
                json={
                    "apiVersion": "authentication.k8s.io/v1",
                    "kind": "TokenReview",
                    "spec": {"token": token, "audiences": [self.audience]},
                },
            ) as response:
                if response.status_code not in {200, 201}:
                    raise AuthError("The cluster did not accept the workload verification request.")
                body = bytearray()
                deadline = time.monotonic() + 20
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if time.monotonic() > deadline:
                        raise AuthError("The cluster verification response took too long.")
                    if len(body) > 65536:
                        raise AuthError("The cluster verification response is too large.")
                review = json.loads(body)
            status = review["status"]
            subject = status["user"]["username"]
            if (
                status.get("authenticated") is not True
                or self.audience not in status.get("audiences", [])
                or subject not in self.allowed_accounts
                or status.get("error")
            ):
                raise AuthError("This workload is not authorized.")
            return {
                "kind": "workload",
                "issuer": self.api_server,
                "subject": subject,
                "account_id": principal_id(self.api_server, subject),
            }
        except (httpx.HTTPError, ValueError, TypeError, KeyError):
            raise AuthError("The workload could not be verified with its cluster.") from None

    def close(self) -> None:
        self.client.close()
