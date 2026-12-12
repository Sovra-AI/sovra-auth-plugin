"""Rebuild the template's immutable workspace asset manifest."""

import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
manifest = {
    "api_version": 3,
    "title": "Set up local or server sign-in",
    "description": "Choose local use, your sign-in server, Kubernetes access or a shared service. Save public setup choices without exposing credentials.",
    "entry": "workspace/index.html",
    "state_version": 1,
    "assets": {
        f"workspace/{name}": hashlib.sha256((root / "workspace" / name).read_bytes()).hexdigest()
        for name in ("index.html", "app.js", "styles.css")
    },
}
(root / "sovra-workspace.json").write_text(
    json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
)
