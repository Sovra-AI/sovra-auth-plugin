---
name: auth-service
description: Use to configure shared-service token verification and distinguish human access from workload identity.
metadata:
  sovra-title: Run authentication for a service
  sovra-example: Help me protect a service running on my server or Kubernetes
---

Read service-guide.md. Determine the trusted issuer, API audience and authorization policy before preparing deployment files. Never accept desktop ID tokens as generic API credentials or use a shared current-user variable. Explain that authentication does not replace tenant or object-level authorization. Prepare configuration and deployment changes for review before applying them. Use non-root containers, TLS, read-only filesystems and narrow service-account permissions. No credentials belong in chat, workspace state or ConfigMaps.
