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
        setup_store_factory=lambda: SimpleNamespace(save=lambda setup: None),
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

def execute(value, emit, cancel, **kwargs):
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


def test_saved_setup_lookup_never_opens_a_credential_store():
    events = []
    value = request(json.dumps({"version": 1, "operation": "saved", "setup": None}))
    execute(
        value,
        events.append,
        threading.Event(),
        sessions_factory=lambda _: pytest.fail("credential store opened"),
        setup_store_factory=lambda: SimpleNamespace(load=lambda: setup()["setup"]),
    )
    assert events == [{"event": "saved_setup", "setup": setup()["setup"]}]


def test_failed_setup_save_rolls_back_new_credentials():
    events = []
    removed = []

    def fail_save(value):
        raise AuthError("Storage is unavailable.")

    class FakeSessions:
        def __init__(self, profile):
            pass

        def login(self, **kwargs):
            return SimpleNamespace()

        def discard(self, session):
            removed.append(True)

        def close(self):
            pass

    with pytest.raises(AuthError, match="Storage"):
        execute(
            setup(),
            events.append,
            threading.Event(),
            sessions_factory=FakeSessions,
            setup_store_factory=lambda: SimpleNamespace(save=fail_save),
        )
    assert removed == [True]
    assert all(event["event"] != "signed_in" for event in events)


def test_project_password_fields_are_private_and_never_saved_with_setup():
    from types import SimpleNamespace

    from sovra_auth.oidc import Principal
    from sovra_auth.project_config import ProjectProfile

    value = {
        "version": 1,
        "operation": "login",
        "setup": {
            "provider": "firebase",
            "client_id": "AIza" + "a" * 35,
            "address": "example-project",
            "tenant": "tenant-a",
        },
        "credentials": {"email": "sam@example.com", "password": "private-password"},
    }
    events, stored = [], []

    class FakeSessions:
        def __init__(self, profile):
            assert isinstance(profile, ProjectProfile)

        def login_project(self, email, password, request_code, cancel):
            assert password == "private-password"
            assert request_code() == "123456"
            return SimpleNamespace(
                principal=Principal(
                    "https://securetoken.google.com/example-project",
                    "sam",
                    "Sam",
                    None,
                    9999999999,
                    "tenant-a",
                )
            )

        def close(self):
            pass

    execute(
        request(json.dumps(value)),
        events.append,
        threading.Event(),
        sessions_factory=FakeSessions,
        setup_store_factory=lambda: SimpleNamespace(save=stored.append),
        request_code=lambda: "123456",
    )
    assert events[-1]["event"] == "signed_in"
    assert "private-password" not in json.dumps(events + stored)
    assert "credentials" not in stored[0]


@pytest.mark.parametrize("operation", ["status", "logout", "check", "saved"])
def test_password_fields_are_rejected_outside_project_login(operation):
    value = setup()
    value["operation"] = operation
    if operation == "saved":
        value["setup"] = None
    value["credentials"] = {"email": "sam@example.com", "password": "private-password"}
    with pytest.raises(AuthError, match="does not accept"):
        request(json.dumps(value))


def test_native_pipe_accepts_only_a_code_after_a_verification_prompt():
    import subprocess
    import sys

    script = """
from sovra_auth import host

def execute(value, emit, cancel, request_code):
    code = request_code()
    emit({'event': 'verified', 'accepted': code == '123456'})

host.execute = execute
host.serve()
"""
    process = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        process.stdin.write((json.dumps(setup()) + "\n").encode())
        process.stdin.flush()
        # Read in a worker so a broken protocol cannot hang the test indefinitely.
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(process.stdout.readline)
            try:
                prompt = json.loads(future.result(timeout=5))
            except Exception:
                process.kill()
                raise
        assert prompt["event"] == "verification_required"
        process.stdin.write(b'{"operation":"verify","code":"123456"}\n')
        process.stdin.flush()
        process.wait(timeout=5)
        assert json.loads(process.stdout.read()) == {
            "version": 1,
            "event": "verified",
            "accepted": True,
        }
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)


def test_recovery_needs_no_password_or_credential_store():
    value = {
        "version": 1,
        "operation": "recover",
        "setup": {
            "provider": "firebase",
            "client_id": "AIza" + "a" * 35,
            "address": "example-project",
        },
        "credentials": {"email": "sam@example.com"},
    }
    events = []

    class FakeProject:
        def __init__(self, profile):
            pass

        def recover(self, email):
            assert email == "sam@example.com"
            return "Check your inbox."

        def close(self):
            pass

    def forbidden(*args):
        pytest.fail("Recovery must not open or modify saved credentials.")

    execute(
        request(json.dumps(value)),
        events.append,
        threading.Event(),
        project_factory=FakeProject,
        sessions_factory=forbidden,
        setup_store_factory=forbidden,
    )
    assert events[-1] == {"event": "recovery_sent", "message": "Check your inbox."}
    value["credentials"]["password"] = "must-not-send"
    with pytest.raises(AuthError, match="email only"):
        request(json.dumps(value))
