"""Smoke-test the actual frozen runtime and write a distributable archive."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check_nested_bundle(bundle: Path, executable: Path) -> None:
    """Exercise the host layout: onedir Python files cannot live in MacOS directly."""
    with tempfile.TemporaryDirectory(prefix="sovra-auth-signing-") as directory:
        app = Path(directory) / "Signing Test.app"
        contents = app / "Contents"
        macos = contents / "MacOS"
        macos.mkdir(parents=True)
        shutil.copytree(bundle, macos / bundle.name, symlinks=True)
        shutil.copyfile(executable, macos / "sovra")
        (macos / "sovra").chmod(0o755)
        (contents / "Info.plist").write_bytes(
            plistlib.dumps(
                {
                    "CFBundleExecutable": "sovra",
                    "CFBundleIdentifier": "com.sovra.authentication.signing-test",
                    "CFBundleName": "Signing Test",
                    "CFBundlePackageType": "APPL",
                    "CFBundleVersion": "1",
                }
            )
        )
        for arguments in (
            ["--force", "--sign", "-"],
            ["--verify", "--deep", "--strict", "--verbose=2"],
        ):
            subprocess.run(  # noqa: S603
                ["/usr/bin/codesign", *arguments, str(app)],
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            )


def main() -> None:
    bundle_name = "sovra-auth.app" if sys.platform == "darwin" else "sovra-auth"
    bundle = ROOT / "dist" / "native" / bundle_name
    executable = (
        bundle / "Contents" / "MacOS" / "sovra-auth"
        if sys.platform == "darwin"
        else bundle / ("sovra-auth.exe" if os.name == "nt" else "sovra-auth")
    )
    if sys.platform == "darwin":
        check_nested_bundle(bundle, executable)
    environment = {
        key: value for key, value in os.environ.items() if key not in {"PYTHONPATH", "PYTHONHOME"}
    }
    # Only our freshly built executable and fixed smoke-test arguments run here.
    local = subprocess.run(  # noqa: S603
        [str(executable), "status"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
        env=environment,
    )
    if json.loads(local.stdout).get("mode") != "local":
        raise RuntimeError("Frozen runtime local status failed")
    # Malformed host input must fail safely, without accepting arbitrary operations.
    host = subprocess.run(  # noqa: S603
        [str(executable), "host"],
        input='{"version":99,"secret":"smoke-private-marker"}\n',
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
        env=environment,
    )
    if (
        json.loads(host.stdout).get("event") != "failed"
        or "smoke-private-marker" in host.stdout + host.stderr
    ):
        raise RuntimeError("Frozen runtime request validation failed")
    target = sys.argv[1]
    if target not in {"macos-arm64", "windows-x64", "linux-x64"}:
        raise ValueError("Choose a supported bundle target")
    expected_architectures = {
        "macos-arm64": {"arm64", "aarch64"},
        "windows-x64": {"amd64", "x86_64"},
        "linux-x64": {"x86_64", "amd64"},
    }
    if platform.machine().lower() not in expected_architectures[target]:
        raise RuntimeError("Runner architecture does not match the bundle target")
    archive = Path(
        shutil.make_archive(
            str(ROOT / "dist" / f"sovra-auth-{target}"),
            "zip" if os.name == "nt" else "gztar",
            root_dir=ROOT / "dist" / "native",
            base_dir=bundle_name,
        )
    )
    with archive.open("rb") as source:
        checksum = hashlib.file_digest(source, "sha256").hexdigest()
    archive.with_name(archive.name + ".sha256").write_text(
        f"{checksum}  {archive.name}\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"Frozen runtime smoke checks passed: {target}")


if __name__ == "__main__":
    main()
