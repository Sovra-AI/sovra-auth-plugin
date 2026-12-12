"""User entry points; credentials reach stdout only for Kubernetes ExecCredential."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from .config import AuthError, Profile
from .session import Sessions


def local_identity() -> dict:
    return {
        "mode": "local",
        "display_name": getpass.getuser(),
        "trust": "This operating-system account only; not a remote login.",
    }


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description="Local and server authentication for Sovra")
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("host", help="Trusted native host protocol over stdio")
    configure = commands.add_parser("configure", help="Save a public provider profile")
    configure.add_argument("--output", type=Path, required=True)
    configure.add_argument("--name", required=True)
    configure.add_argument("--provider", choices=["supabase", "google", "entra", "oidc"])
    configure.add_argument("--issuer")
    configure.add_argument("--address", default="")
    configure.add_argument("--tenant", default="")
    configure.add_argument("--cloud", choices=["public", "government", "china"], default="public")
    configure.add_argument("--client-id", required=True)
    configure.add_argument("--callback-port", type=int)
    configure.add_argument("--scope", action="append", default=[])
    configure.add_argument("--cluster-url")
    configure.add_argument("--allow-loopback", action="store_true")
    for name in ("login", "logout", "status", "kube-credential"):
        command = commands.add_parser(name)
        command.add_argument("--profile", type=Path, required=name != "status")
        if name == "kube-credential":
            command.add_argument("--allow-browser", action="store_true")
    server = commands.add_parser("serve", help="Verify resource access tokens for a shared service")
    server.add_argument("--profile", type=Path, required=True)
    server.add_argument("--audience", required=True)
    server.add_argument("--required-scope", action="append", default=[])
    server.add_argument("--allow-subject", action="append")
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=9476)
    server.add_argument("--allowed-host", action="append", required=True)
    server.add_argument("--behind-tls-proxy", action="store_true")
    workload = commands.add_parser(
        "serve-workload", help="Verify projected Kubernetes tokens with TokenReview"
    )
    workload.add_argument("--api-server", required=True)
    workload.add_argument("--ca-file", type=Path, required=True)
    workload.add_argument("--reviewer-token", type=Path, required=True)
    workload.add_argument("--audience", required=True)
    workload.add_argument("--allow-account", action="append", required=True)
    workload.add_argument("--host", default="127.0.0.1")
    workload.add_argument("--port", type=int, default=9476)
    workload.add_argument("--allowed-host", action="append", required=True)
    workload.add_argument("--behind-tls-proxy", action="store_true")
    mcp = commands.add_parser("mcp", help="Expose safe authentication actions, never credentials")
    mcp.add_argument("--profile", type=Path)
    mcp.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    mcp.add_argument("--port", type=int, default=9475)
    return root


def run(args) -> dict | None:
    if args.command == "host":
        from .host import serve

        serve()
        return None
    if args.command == "configure":
        if args.provider:
            from dataclasses import replace

            from .providers import provider_profile

            if args.issuer or args.allow_loopback:
                raise AuthError("Use the provider's address field; preset providers require HTTPS.")
            profile = provider_profile(
                args.provider,
                name=args.name,
                client_id=args.client_id,
                address=args.address,
                tenant=args.tenant,
                cloud=args.cloud,
            )
            profile = replace(
                profile,
                callback_port=profile.callback_port
                if args.callback_port is None
                else args.callback_port,
                scopes=tuple(dict.fromkeys([*profile.scopes, *args.scope])),
                cluster_url=args.cluster_url,
            )
        else:
            if not args.issuer:
                raise AuthError("Choose a provider, or supply the exact issuer address.")
            profile = Profile(
                args.name,
                args.issuer,
                args.client_id,
                45876 if args.callback_port is None else args.callback_port,
                tuple(dict.fromkeys(["openid", "profile", "email", *args.scope])),
                args.cluster_url,
                args.allow_loopback,
            )
        try:
            descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                json.dump(asdict(profile), output, indent=2)
                output.write("\n")
        except OSError:
            raise AuthError(
                "The profile could not be created. Choose an existing directory and a new filename."
            ) from None
        return {
            "saved": str(args.output),
            "message": "Public settings saved; no connection was made.",
        }
    if args.command == "status" and args.profile is None:
        return local_identity()
    if args.command == "mcp":
        from .mcp_server import serve

        serve(args.profile, args.transport, args.port)
        return None
    if args.command == "serve-workload":
        from .workload import TokenReviewVerifier

        verifier = TokenReviewVerifier(
            api_server=args.api_server,
            ca_file=args.ca_file,
            reviewer_token=args.reviewer_token,
            audience=args.audience,
            allowed_accounts=frozenset(args.allow_account),
        )
        serve_verifier(args, verifier)
        return None
    profile = Profile.load(args.profile)
    if args.command == "serve":
        from .service import ResourcePolicy, ResourceVerifier

        verifier = ResourceVerifier(
            profile,
            ResourcePolicy(
                args.audience,
                frozenset(args.required_scope),
                frozenset(args.allow_subject) if args.allow_subject is not None else None,
            ),
        )
        serve_verifier(args, verifier)
        return None
    sessions = Sessions(profile)
    try:
        if args.command == "login":
            return sessions.login().principal.public()
        if args.command == "logout":
            return sessions.logout()
        if args.command == "status":
            return sessions.current().principal.public()
        if args.command == "kube-credential":
            from .kubernetes import credential

            return credential(
                os.environ.get("KUBERNETES_EXEC_INFO", ""),
                sessions,
                allow_browser=args.allow_browser,
            )
    finally:
        sessions.close()
    raise AuthError("Choose a supported authentication command.")


def serve_verifier(args, verifier) -> None:
    import uvicorn

    from .service import application

    try:
        if args.host not in {"127.0.0.1", "::1", "localhost"} and not args.behind_tls_proxy:
            raise AuthError("Remote serving requires an explicitly configured TLS proxy.")
        uvicorn.run(
            application(verifier, allowed_hosts=args.allowed_host),
            host=args.host,
            port=args.port,
            access_log=False,
            proxy_headers=False,
            limit_concurrency=32,
            timeout_keep_alive=5,
            h11_max_incomplete_event_size=16384,
        )
    finally:
        verifier.close()


def main() -> None:
    args = parser().parse_args()
    try:
        result = run(args)
        if result is not None:
            print(json.dumps(result))
    except AuthError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        print("Cancelled. No credentials were printed.", file=sys.stderr)
        raise SystemExit(130) from None
