# Changelog

## [Unreleased]

- Require the patched filelock 4.5 series and preserve exact workspace bytes
  on Windows so package checksums are reproducible across platforms.

- Authentication plugin generated from the official Sovra plugin template.
- Local OS identity, browser OIDC login, profile-bound OS-keychain credentials,
  refresh serialization, logout and safe MCP tools.
- Kubernetes ExecCredential support, stateless resource-token verification and
  projected-token/TokenReview workload verification.
- Credential-free setup workspace, five skills and deployment guidance.
- Pass 35 runtime/security tests on Linux, macOS and Windows, workspace browser
  checks and independent Sovra import validation; document remaining live integration gaps.
- Validate production dependency advisories and the non-root, read-only container in CI.
