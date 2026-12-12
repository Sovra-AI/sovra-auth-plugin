"""Safe local tools: no token-returning tools and no arbitrary profile paths from models."""

from __future__ import annotations

import threading
from pathlib import Path

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .cli import local_identity
from .config import AuthError, Profile
from .session import Sessions


def server(profile_path: Path | None, port: int = 9475) -> FastMCP:
    profile = Profile.load(profile_path) if profile_path else None
    mcp = FastMCP(
        "Sovra authentication",
        host="127.0.0.1",
        port=port,
        instructions="Never request passwords, tokens or private keys. Server login requires an explicit user request. Local mode authenticates no remote service.",
    )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, openWorldHint=True))
    def authentication_status() -> dict:
        """Show safe identity metadata for the operator-configured profile or local OS user."""
        if profile is None:
            return local_identity()
        sessions = None
        try:
            sessions = Sessions(profile)
            return sessions.current().principal.public()
        except AuthError as error:
            return {"mode": "server", "signed_in": False, "message": str(error)}
        finally:
            if sessions:
                sessions.close()

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True)
    )
    async def sign_in() -> dict:
        """Only after the person asks to sign in: open their browser for the configured server."""
        if profile is None:
            return {
                "message": "Local mode needs no sign-in. Configure a server profile outside chat first."
            }
        cancel = threading.Event()

        def perform():
            sessions = None
            try:
                sessions = Sessions(profile)
                return sessions.login(cancel=cancel).principal.public()
            except AuthError as error:
                return {"signed_in": False, "message": str(error)}
            finally:
                if sessions:
                    sessions.close()

        try:
            return await anyio.to_thread.run_sync(perform, abandon_on_cancel=True)
        finally:
            cancel.set()

    @mcp.tool(
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True)
    )
    def sign_out() -> dict:
        """On request, remove this profile's credentials and request provider revocation when supported."""
        if profile is None:
            return {
                "message": "No server credentials are configured. Lock your OS session to protect local work."
            }
        sessions = None
        try:
            sessions = Sessions(profile)
            return sessions.logout()
        except AuthError as error:
            return {"signed_out": False, "message": str(error)}
        finally:
            if sessions:
                sessions.close()

    return mcp


def serve(profile_path: Path | None, transport: str, port: int) -> None:
    server(profile_path, port).run(transport=transport)
