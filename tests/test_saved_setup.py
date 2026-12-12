"""Remembering connection details must never restore identity or overwrite on failure."""

import json
import os

import pytest

from sovra_auth.config import AuthError
from sovra_auth.saved_setup import SavedSetup

SETUP = {"provider": "google", "client_id": "123-abc.apps.googleusercontent.com"}


def test_setup_roundtrip_contains_no_session_or_credentials(tmp_path):
    store = SavedSetup(tmp_path)
    assert store.load() is None
    store.save(SETUP)
    assert store.load() == SETUP
    assert set(json.loads(store.path.read_text())) == {"version", "setup"}
    if os.name == "posix":
        assert store.path.stat().st_mode & 0o777 == 0o600


def test_failed_atomic_replace_preserves_previous_connection(tmp_path, monkeypatch):
    store = SavedSetup(tmp_path)
    store.save(SETUP)
    old = store.path.read_bytes()

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(AuthError, match="could not be remembered"):
        store.save({**SETUP, "client_id": "456-def.apps.googleusercontent.com"})
    assert store.path.read_bytes() == old
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize(
    "extra", [{"password": "secret"}, {"refresh_token": "secret"}, {"command": "bad"}]
)
def test_secret_and_command_fields_never_persist(tmp_path, extra):
    store = SavedSetup(tmp_path)
    with pytest.raises(AuthError):
        store.save({**SETUP, **extra})
    assert not store.path.exists()


def test_corrupt_or_oversized_setup_fails_without_modification(tmp_path):
    store = SavedSetup(tmp_path)
    for raw in (b"not JSON", b"x" * 16385, b'{"version":true,"setup":{}}'):
        store.path.write_bytes(raw)
        with pytest.raises(AuthError):
            store.load()
        assert store.path.read_bytes() == raw
