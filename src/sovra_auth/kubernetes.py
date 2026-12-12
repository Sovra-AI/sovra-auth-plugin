"""Explicit Kubernetes ExecCredential contract; never reads or executes kubeconfig."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from .config import AuthError, Profile
from .session import Sessions

VERSIONS = {"client.authentication.k8s.io/v1", "client.authentication.k8s.io/v1beta1"}


def exec_request(raw: str, profile: Profile) -> tuple[str, bool]:
    if not profile.cluster_url:
        raise AuthError("This profile is not bound to a Kubernetes cluster URL.")
    try:
        if len(raw) > 262144:
            raise ValueError("oversized")
        request = json.loads(raw)
        version = request["apiVersion"]
        spec = request["spec"]
        cluster = spec["cluster"]
        if request.get("kind") != "ExecCredential" or version not in VERSIONS:
            raise ValueError("version")
        if cluster["server"] != profile.cluster_url or cluster.get(
            "insecure-skip-tls-verify", False
        ):
            raise ValueError("cluster binding")
        if type(spec.get("interactive")) is not bool:
            raise ValueError("interactive")
        return version, spec["interactive"]
    except (ValueError, KeyError, TypeError):
        raise AuthError(
            "Invalid Kubernetes exec request, wrong cluster, or insecure TLS. Set provideClusterInfo and interactiveMode in the trusted kubeconfig entry."
        ) from None


def credential(raw: str, sessions: Sessions, *, allow_browser: bool = False) -> dict:
    version, interactive = exec_request(raw, sessions.profile)
    try:
        session = sessions.current()
    except AuthError:
        if not (interactive and allow_browser):
            raise AuthError(
                "Kubernetes needs a fresh sign-in. Run sovra-auth login separately; no browser was opened."
            ) from None
        session = sessions.login()
    return {
        "apiVersion": version,
        "kind": "ExecCredential",
        "status": {
            "token": session.id_token,
            "expirationTimestamp": datetime.fromtimestamp(session.principal.expires_at, UTC)
            .isoformat()
            .replace("+00:00", "Z"),
        },
    }
