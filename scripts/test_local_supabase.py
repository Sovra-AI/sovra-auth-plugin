"""Opt-in live control; credentials/status JSON must live outside the checkout.

Run with this worktree's Python. Uses real HTTPS, Auth APIs, host subprocesses,
and the OS credential store. It removes its user/session and restores public setup.
"""

import argparse
import json
import os
import selectors
import ssl
import subprocess
import sys
import time
from pathlib import Path

import certifi
import httpx

from sovra_auth.project_config import ProjectProfile
from sovra_auth.saved_setup import SavedSetup
from sovra_auth.vault import Vault


def host(setup, operation, credentials=None):
    request = {"version": 1, "operation": operation, "setup": setup}
    if credentials is not None:
        request["credentials"] = credentials
    child = subprocess.Popen(  # noqa: S603 — fixed companion beside this private virtualenv's Python
        [str(Path(sys.executable).with_name("sovra-auth")), "host"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    frames = []
    try:
        child.stdin.write(json.dumps(request).encode() + b"\n")
        child.stdin.flush()
        selector = selectors.DefaultSelector()
        selector.register(child.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + 40
        pending = b""
        while time.monotonic() < deadline:
            if not selector.select(timeout=1):
                continue
            chunk = os.read(child.stdout.fileno(), 16384)
            if not chunk:
                break
            pending += chunk
            if len(pending) > 65536:
                raise RuntimeError("Oversized host response")
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                frames.append(json.loads(line))
        child.wait(timeout=5)
        return frames[-1] if frames else {"event": "missing"}
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        child.stdin.close()
        child.stdout.close()


def require(condition, label):
    if not condition:
        raise RuntimeError(label)
    print("PASS:", label, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status", type=Path, required=True)
    parser.add_argument("--credentials", type=Path, required=True)
    parser.add_argument("--ca", type=Path, required=True)
    args = parser.parse_args()
    config = json.loads(args.status.read_text())
    credentials = json.loads(args.credentials.read_text())
    address = config["API_URL"].rstrip("/")
    require(address.startswith("https://127.0.0.1:"), "HTTPS loopback destination")
    setup = {
        "provider": "supabase_project",
        "client_id": config["ANON_KEY"],
        "address": address,
        "name": "supabase-control-20261213",
    }
    profile = ProjectProfile("supabase_project", config["ANON_KEY"], address, name=setup["name"])
    vault = Vault()
    require(vault.load(profile) is None, "Test profile has no existing credentials")
    saved = SavedSetup().path
    require(not saved.is_symlink(), "Saved setup is a regular path")
    original_setup = saved.read_bytes() if saved.exists() else None
    bundle = Path(certifi.where())
    original_ca = bundle.read_bytes()
    context = ssl.create_default_context(cafile=str(args.ca))
    client = httpx.Client(verify=context, trust_env=False, timeout=20)
    admin = {
        "apikey": config["SERVICE_ROLE_KEY"],
        "Authorization": "Bearer " + config["SERVICE_ROLE_KEY"],
    }
    public = {"apikey": config["ANON_KEY"]}
    user_id = None
    try:
        response = client.post(
            address + "/auth/v1/admin/users",
            headers=admin,
            json={**credentials, "email_confirm": True},
        )
        require(response.status_code in (200, 201), "Create disposable confirmed account")
        user_id = response.json()["id"]
        wrong = {**credentials, "password": credentials["password"] + "-wrong"}
        response = client.post(
            address + "/auth/v1/token?grant_type=password", headers=public, json=wrong
        )
        require(response.status_code == 400, "Control rejects wrong password")
        response = client.post(
            address + "/auth/v1/token?grant_type=password", headers=public, json=credentials
        )
        require(response.status_code == 200, "Control accepts requested login")
        control = response.json()
        response = client.get(
            address + "/auth/v1/user",
            headers={**public, "Authorization": "Bearer " + control["access_token"]},
        )
        require(
            response.status_code == 200 and response.json()["id"] == user_id,
            "Control authenticates the expected user",
        )
        # This private virtualenv trusts only the additional disposable CA.
        # Verification stays enabled; neither system trust nor production code changes.
        bundle.write_bytes(original_ca + b"\n" + args.ca.read_bytes())
        result = host(setup, "login", wrong)
        require(result.get("event") == "failed", "Plugin rejects wrong password")
        result = host(setup, "login", credentials)
        require(result.get("event") == "signed_in", "Plugin host signs in against real Supabase")
        session = vault.load(profile)
        require(session is not None, "Plugin persists credentials in OS keychain")
        require(
            session.principal.subject == user_id
            and result["principal"]["account_id"] == session.principal.account_id,
            "Plugin returns verified account identity",
        )
        result = host(setup, "status")
        require(result.get("event") == "signed_in", "New plugin process restores verified session")
        result = host(setup, "logout")
        require(result.get("event") == "signed_out", "Plugin signs out")
        require(vault.load(profile) is None, "Plugin removes its keychain credentials")
        require(host(setup, "status").get("event") == "failed", "Signed-out session cannot restore")
        response = client.post(
            address + "/auth/v1/token?grant_type=refresh_token",
            headers=public,
            json={"refresh_token": session.refresh_token},
        )
        require(response.status_code == 400, "Logout revokes the refresh credential")
    finally:
        vault.delete(profile)
        bundle.write_bytes(original_ca)
        if original_setup is None:
            saved.unlink(missing_ok=True)
        else:
            saved.write_bytes(original_setup)
            saved.chmod(0o600)
        if user_id is not None:
            response = client.delete(address + "/auth/v1/admin/users/" + user_id, headers=admin)
            require(response.status_code in (200, 204), "Remove disposable account")
        client.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Print only our fixed assertion text, never HTTP payloads or credentials.
        print("FAIL:", str(error) if type(error) is RuntimeError else type(error).__name__)
        raise SystemExit(1) from None
