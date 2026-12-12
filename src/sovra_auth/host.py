"""Versioned stdio interface for a bundled, trusted native host.

One process owns one request. There are no filesystem paths or executable names
in the protocol. Browser URLs and verified public principals reach the host;
credentials remain exclusively in the companion's OS credential store.
"""

from __future__ import annotations

import json
import os
import queue
import sys
import threading
import time
from collections.abc import Callable

from .config import AuthError
from .project_auth import ProjectAuth
from .project_config import ProjectProfile
from .saved_setup import SavedSetup, checked_setup, connection_profile
from .session import Sessions

MAX_REQUEST_BYTES = 16384


def request(line: str) -> dict:
    try:
        value = json.loads(line)
    except (ValueError, TypeError):
        raise AuthError("The sign-in request could not be read. Please retry.") from None
    if (
        not isinstance(value, dict)
        or not {"version", "operation", "setup"} <= set(value)
        or not set(value) <= {"version", "operation", "setup", "credentials"}
        or type(value["version"]) is not int
        or value["version"] != 1
        or not isinstance(value["operation"], str)
        or value["operation"] not in {"check", "login", "status", "logout", "saved", "recover"}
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
    credentials = value.get("credentials")
    project_login = (
        (
            value["operation"] == "login"
            and isinstance(connection_profile(value["setup"]), ProjectProfile)
        )
        if value["setup"] is not None
        else False
    )
    if project_login:
        if (
            not isinstance(credentials, dict)
            or set(credentials) != {"email", "password"}
            or any(not isinstance(item, str) or len(item) > 4096 for item in credentials.values())
        ):
            raise AuthError("Enter your account email and password in the secure sign-in form.")
    elif value["operation"] == "recover":
        if (
            not isinstance(connection_profile(value["setup"]), ProjectProfile)
            or not isinstance(credentials, dict)
            or set(credentials) != {"email"}
            or not isinstance(credentials["email"], str)
            or len(credentials["email"]) > 254
        ):
            raise AuthError(
                "Password recovery needs a project connection and your account email only."
            )
    elif "credentials" in value:
        raise AuthError("This operation does not accept an account password.")
    return value


def execute(
    value: dict,
    emit: Callable[[dict], None],
    cancel: threading.Event,
    *,
    sessions_factory=Sessions,
    setup_store_factory=SavedSetup,
    request_code=None,
    project_factory=ProjectAuth,
) -> None:
    if cancel.is_set():
        raise AuthError("Sign-in was cancelled.")
    if value["operation"] == "saved":
        emit({"event": "saved_setup", "setup": setup_store_factory().load()})
        return
    profile = connection_profile(value["setup"])
    if cancel.is_set():
        raise AuthError("Sign-in was cancelled.")
    if value["operation"] == "recover":
        provider = project_factory(profile)
        try:
            emit({"event": "checking"})
            message = provider.recover(value["credentials"]["email"])
            if cancel.is_set():
                raise AuthError("Stopped waiting. Your service may still send the requested email.")
            emit({"event": "recovery_sent", "message": message})
        finally:
            provider.close()
        return
    if value["operation"] == "check":
        from .oidc import Oidc

        if isinstance(profile, ProjectProfile):
            raise AuthError("Enter your account details to verify this project connection.")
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

            if isinstance(profile, ProjectProfile):
                credentials = value["credentials"]
                try:
                    session = sessions.login_project(
                        credentials["email"],
                        credentials["password"],
                        request_code=request_code,
                        cancel=cancel,
                    )
                finally:
                    credentials.clear()
            else:
                session = sessions.login(open_browser=open_browser, cancel=cancel)
            if cancel.is_set():
                sessions.discard(session)
                raise AuthError("Sign-in was cancelled.")
            try:
                setup_store_factory().save(value["setup"])
            except AuthError:
                sessions.discard(session)
                raise
            if cancel.is_set():
                sessions.discard(session)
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

        codes = queue.Queue(maxsize=1)
        awaiting_code = threading.Event()

        def request_code() -> str:
            awaiting_code.set()
            emit({"event": "verification_required", "method": "totp"})
            deadline = time.monotonic() + 300
            try:
                while not cancel.is_set() and time.monotonic() < deadline:
                    try:
                        return codes.get(timeout=0.1)
                    except queue.Empty:
                        pass
                raise AuthError("Sign-in was cancelled.")
            finally:
                awaiting_code.clear()

        def watch_input() -> None:
            # Only a bounded verification code is accepted after the initial
            # request. EOF, malformed input or any other message cancels it.
            while not cancel.is_set():
                line = bytearray()
                while len(line) <= 1024 and not line.endswith(b"\n"):
                    chunk = os.read(sys.stdin.fileno(), 1)
                    if not chunk:
                        cancel.set()
                        return
                    line.extend(chunk)
                try:
                    message = json.loads(line)
                    if (
                        len(line) > 1024
                        or not awaiting_code.is_set()
                        or not isinstance(message, dict)
                        or set(message) != {"operation", "code"}
                        or message["operation"] != "verify"
                        or not isinstance(message["code"], str)
                        or len(message["code"]) != 6
                        or not message["code"].isascii()
                        or not message["code"].isdigit()
                    ):
                        raise ValueError("invalid follow-up")
                    codes.put_nowait(message["code"])
                except (ValueError, UnicodeError, queue.Full):
                    cancel.set()
                    return

        threading.Thread(target=watch_input, daemon=True).start()
        execute(value, emit, cancel, request_code=request_code)
    except AuthError as error:
        emit({"event": "failed", "message": str(error)})
    except (BrokenPipeError, KeyboardInterrupt):
        cancel.set()
