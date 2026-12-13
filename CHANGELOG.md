# Changelog

## [Unreleased]

- Explain how to retry a Supabase sign-in when the password or authenticator code is incorrect.

- Allow Supabase project login to a local Docker service at literal loopback HTTP addresses. Remote projects still require HTTPS, and redirects remain disabled.

- Build the macOS companion as a signed nested app bundle and verify the host
  bundle signing layout, keeping Python resources outside executable directories.

- Request Entra refresh-token consent explicitly so saved sign-ins can renew
  after expiry in public, government and China clouds.

- Limit cancelled-login cleanup to the exact saved session created by that
  attempt, preserving any newer login or refresh for the same connection.

- Explain documented provider failures with safe, actionable messages and clear
  revoked project credentials even when their cached expiry has not passed.
- Add explicit project password-reset email requests over the private native
  interface, preserving provider recovery pages and hiding account existence.

- Extend the private native host protocol for project email/password sign-in and
  bounded TOTP responses. Passwords cannot accompany status/logout/setup requests,
  never enter remembered setup, and are discarded after authentication attempts.

- Remember validated public native connection details separately from credentials;
  restoring a connection still requires verification with its provider.
- Add direct Supabase and Firebase/Identity Platform authentication adapters with
  online token verification, tenant-bound identities, TOTP challenge handling and
  credential persistence only after completed verification. These adapters are
  not yet exposed through the native sign-in form.
- Separate provider revocation from local credential removal; Firebase remote
  revocation remains an administrator operation, without requesting privileged keys.

- Add locked standalone-runtime builds for macOS, Windows and Linux, with frozen
  executable smoke tests and checksummed CI archives. Host installer integration
  remains in progress; these are build artifacts, not a published release.

- Begin advanced sign-in integration with provider-specific public setup for
  Supabase OAuth server, Google accounts, Microsoft Entra clouds and generic OIDC.
- Add a bounded, versioned native-host interface with cancellation and public
  identity results; first-screen integration and bundled delivery remain in progress.
- Add provider validation and native pipe regressions, including the canonical
  Azure China issuer and cancellation arriving with the initial request.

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
