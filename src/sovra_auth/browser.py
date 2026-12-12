"""A bounded one-use loopback callback owned by one browser login attempt."""

from __future__ import annotations

import socket
import threading
import time
import webbrowser
from collections.abc import Callable
from urllib.parse import urlsplit

from .config import AuthError
from .oidc import Attempt, Oidc, Session


def login(
    provider: Oidc,
    *,
    open_browser: Callable[[str], object] = webbrowser.open,
    cancel: threading.Event | None = None,
) -> Session:
    def check_cancelled():
        if cancel is not None and cancel.is_set():
            raise AuthError("Sign-in was cancelled.")

    check_cancelled()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind(("127.0.0.1", provider.profile.callback_port))
            listener.listen(4)
            listener.settimeout(0.2)
        except OSError:
            raise AuthError(
                "The return port is busy. Close the other login attempt or use a registered port."
            ) from None
        port = listener.getsockname()[1]
        attempt = Attempt(f"http://127.0.0.1:{port}/callback")
        url = provider.authorization_url(attempt)
        check_cancelled()
        if open_browser(url) is False:
            raise AuthError("The browser could not open. Configure your system browser and retry.")
        while time.monotonic() < attempt.deadline:
            check_cancelled()
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            with connection:
                connection.settimeout(1)
                request = bytearray()
                try:
                    while b"\r\n\r\n" not in request and len(request) <= 8192:
                        chunk = connection.recv(1024)
                        if not chunk:
                            break
                        request.extend(chunk)
                    if len(request) > 8192 or b"\r\n\r\n" not in request:
                        continue
                    lines = request.decode("ascii").split("\r\n")
                    method, target, protocol = lines[0].split(" ")
                    headers = [line.split(":", 1) for line in lines[1:] if ":" in line]
                    hosts = [value.strip() for key, value in headers if key.lower() == "host"]
                    expected_host = urlsplit(attempt.redirect_uri).netloc
                    if (
                        method != "GET"
                        or protocol not in {"HTTP/1.0", "HTTP/1.1"}
                        or hosts != [expected_host]
                    ):
                        continue
                    code = attempt.code(target)
                    if code is None:
                        body = b"This is not the active sign-in callback."
                        status = b"400 Bad Request"
                    else:
                        body = b"Return to Sovra. It is verifying your sign-in with the server."
                        status = b"200 OK"
                    connection.sendall(
                        b"HTTP/1.1 "
                        + status
                        + b"\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: "
                        + str(len(body)).encode()
                        + b"\r\n\r\n"
                        + body
                    )
                    if code is not None:
                        check_cancelled()
                        return provider.exchange(attempt, code)
                except (TimeoutError, OSError, UnicodeError, ValueError):
                    continue
        raise AuthError("Sign-in timed out. Please try again.")
