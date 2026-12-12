"""Versioned stdio interface for a bundled, trusted native host.

One process owns one request. There are no filesystem paths or executable names
in the protocol. Browser URLs and verified public principals reach the host;
credentials remain exclusively in the companion's OS credential store.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from collections.abc import Callable

from .config import AuthError
from .providers import provider_profile
from .saved_setup import SavedSetup, checked_setup
from .session import Sessions

MAX_REQUEST_BYTES = 16384


def request(line: str) -> dict:
    try:
        value = json.loads(line)
    except (ValueError, TypeError):
        raise AuthError("The sign-in request could not be read. Please retry.") from None
    if (
        not isinstance(value, dict)
        or set(value) != {"version", "operation", "setup"}
        or type(value["version"]) is not int
        or value["version"] != 1
        or not isinstance(value["operation"], str)
        or value["operation"] not in {"check", "login", "status", "logout", "saved"}
    ):
        raise AuthError(
            "This sign-in request is not supported. Update Sovra and its sign-in plugin."
        )
    # Validate before constructing a credential backend or making any request.
    if value["operation"] == "saved":
        if value["setup"] is not None:
            raise AuthError("Saved connection lookup does not accept new settings.")
    else:
        checked_setup(value["setup"])
    return value


def execute(
    value: dict,
    emit: Callable[[dict], None],
    cancel: threading.Event,
    *,
    sessions_factory=Sessions,
    setup_store_factory=SavedSetup,
) -> None:
    if cancel.is_set():
        raise AuthError("Sign-in was cancelled.")
    if value["operation"] == "saved":
        emit({"event": "saved_setup", "setup": setup_store_factory().load()})
        return
    profile = provider_profile(**value["setup"])
    if cancel.is_set():
        raise AuthError("Sign-in was cancelled.")
    if value["operation"] == "check":
        from .oidc import Oidc

        provider = Oidc(profile)
        try:
            emit({"event": "checking"})
            provider.discover()
            if cancel.is_set():
                raise AuthError("Connection check was cancelled.")
            emit({"event": "checked", "issuer": profile.issuer, "binding": profile.binding})
        finally:
            provider.close()
        return
    sessions = sessions_factory(profile)
    try:
        operation = value["operation"]
        if operation == "login":
            emit({"event": "checking"})

            def open_browser(url: str) -> bool:
                if cancel.is_set():
                    return False
                emit({"event": "browser", "url": url})
                return True

            session = sessions.login(open_browser=open_browser, cancel=cancel)
            if cancel.is_set():
                sessions.logout()
                raise AuthError("Sign-in was cancelled.")
            try:
                setup_store_factory().save(value["setup"])
            except AuthError:
                sessions.logout()
                raise
            if cancel.is_set():
                sessions.logout()
                raise AuthError("Sign-in was cancelled.")
            emit(
                {
                    "event": "signed_in",
                    "binding": profile.binding,
                    "principal": session.principal.public(),
                }
            )
        elif operation == "status":
            session = sessions.current()
            if cancel.is_set():
                raise AuthError("The account check was cancelled.")
            emit(
                {
                    "event": "signed_in",
                    "binding": profile.binding,
                    "principal": session.principal.public(),
                }
            )
        elif operation == "logout":
            emit({"event": "signed_out", **sessions.logout()})
    finally:
        sessions.close()


def serve() -> None:
    """Native host keeps stdin open; cancel or pipe closure abandons the operation."""
    output_lock = threading.Lock()
    cancel = threading.Event()

    def emit(value: dict) -> None:
        with output_lock:
            print(json.dumps({"version": 1, **value}), flush=True)

    try:
        # Do not use a buffered reader here: it can read ahead and hide an
        # already queued cancellation from the watcher that owns the pipe next.
        raw = bytearray()
        while len(raw) <= MAX_REQUEST_BYTES and not raw.endswith(b"\n"):
            chunk = os.read(sys.stdin.fileno(), 1)
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > MAX_REQUEST_BYTES or not raw.endswith(b"\n"):
            raise AuthError("The sign-in request is too large or incomplete.")
        try:
            value = request(raw.decode("utf-8"))
        except UnicodeError:
            raise AuthError("The sign-in request must contain valid text.") from None

        def watch_cancel() -> None:
            # No further operations are accepted on this process. Any extra input
            # or EOF revokes this attempt, including a native host exiting.
            os.read(sys.stdin.fileno(), 1)
            cancel.set()

        threading.Thread(target=watch_cancel, daemon=True).start()
        execute(value, emit, cancel)
    except AuthError as error:
        emit({"event": "failed", "message": str(error)})
    except (BrokenPipeError, KeyboardInterrupt):
        cancel.set()
