"""Build a directory bundle; no Python installation is needed on the user's machine."""

import sys
from pathlib import Path

from PyInstaller.__main__ import run

ROOT = Path(__file__).resolve().parents[1]

if __name__ == "__main__":
    run(
        [
            str(ROOT / "scripts" / "runtime_entry.py"),
            "--name=sovra-auth",
            "--onedir",
            "--noconfirm",
            "--noupx",
            "--paths=" + str(ROOT / "src"),
            "--collect-all=keyring",
            "--collect-submodules=joserfc",
            "--copy-metadata=mcp",
            "--distpath=" + str(ROOT / "dist" / "native"),
            "--workpath=" + str(ROOT / "build" / "native"),
            "--specpath=" + str(ROOT / "build"),
        ]
        + (
            ["--windowed", "--osx-bundle-identifier=com.sovra.authentication"]
            if sys.platform == "darwin"
            else []
        )
    )
