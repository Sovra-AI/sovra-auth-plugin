---
name: uninstall-plugin
description: Use when the person wants to sign out, stop the companion or remove this plugin.
metadata:
  sovra-title: Remove authentication tools
  sovra-example: Help me remove this authentication plugin without losing my work
---

Ask which profile should be removed. On request, use sign_out for that configured profile; report local removal and provider revocation separately. Stop only the companion process belonging to this setup. Removing the Sovra plugin does not automatically stop externally started services or delete keychain credentials. Preserve profile configuration and work unless deletion is explicitly requested. Explain how to revoke remaining browser/provider sessions. Never remove another Kubernetes context, service account or workload deployment without explicit authorization.
