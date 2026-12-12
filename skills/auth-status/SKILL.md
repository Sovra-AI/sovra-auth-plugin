---
name: auth-status
description: Use when a person wants to check their local or server sign-in without exposing credentials.
metadata:
  sovra-title: Check my sign-in
  sovra-example: Check whether I am using this computer locally or signed in to my server
---

Call authentication_status on the configured Sovra authentication connection. If it is unavailable, explain how to start the companion with `uv run --locked sovra-auth mcp` (local mode) or `uv run --locked sovra-auth mcp --profile /absolute/path/profile.json` (server mode), and connect it. Do not invent a signed-in state. Explain that local OS identity is not a remote login. Never request or display tokens, passwords, keys or credential-store contents.
