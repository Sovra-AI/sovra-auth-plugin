"""The native host boundary accepts public setup only and emits no credentials."""

import json
import threading
from types import SimpleNamespace

import pytest

from sovra_auth.config import AuthError
from sovra_auth.host import execute, request


def setup(operation="login"):
    return {
        "version": 1,
        "operation": operation,
        "setup": {
            "provider": "google",
            "client_id": "123-abc.apps.googleusercontent.com",
        },
    }


@pytest.mark.parametrize(
    "mutation",
    [
        {"version": True},
        {"version": 2},
        {"operation": "shell"},
        {"setup": {"provider": "google", "client_id": "x", "command": "bad"}},
        {"path": "/private/credentials"},
    ],
)
def test_host_rejects_unversioned_or_arbitrary_instructions(mutation):
    with pytest.raises(AuthError):
        request(json.dumps({**setup(), **mutation}))


def test_host_emits_only_public_identity_and_closes_session():
    events = []
    closed = []

    class FakeSessions:
        def __init__(self, profile):
            self.profile = profile

        def login(self, **kwargs):
            kwargs["open_browser"]("https://accounts.google.com/authorize?state=test")
            return SimpleNamespace(
                id_token="never-expose",
                refresh_token="never-expose",
                principal=SimpleNamespace(
                    public=lambda: {"account_id": "verified", "mode": "server"}
                ),
            )

        def close(self):
            closed.append(True)

    execute(
        request(json.dumps(setup())),
        events.append,
        threading.Event(),
        sessions_factory=FakeSessions,
    )
    assert [event["event"] for event in events] == ["checking", "browser", "signed_in"]
    assert "never-expose" not in json.dumps(events)
    assert closed == [True]


def test_cancelled_host_never_constructs_session():
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(AuthError, match="cancelled"):
        execute(
            setup(), lambda event: None, cancel, sessions_factory=lambda _: pytest.fail("started")
        )


def test_native_pipe_cancellation_arriving_with_request_is_not_lost():
    import subprocess
    import sys

    script = """
from sovra_auth import host

def execute(value, emit, cancel):
    emit({'event': 'cancelled' if cancel.wait(2) else 'lost_cancel'})

host.execute = execute
host.serve()
"""
    # Interpreter and script are fixed test code, with no external command input.
    process = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        process.stdin.write((json.dumps(setup()) + "\ncancel\n").encode())
        process.stdin.flush()
        process.wait(timeout=5)
        assert json.loads(process.stdout.read())["event"] == "cancelled"
        assert process.returncode == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stdin.close()
        process.stdout.close()
        process.stderr.close()
