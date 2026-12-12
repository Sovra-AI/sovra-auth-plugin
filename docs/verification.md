# Verification evidence

The implementation at `c63606b6d8c01f74040fa43d85edef3814c747aa` passed:

- [Runtime workflow](https://github.com/Sovra-AI/sovra-auth-plugin/actions/runs/49021526816):
  35 tests on Linux, macOS and Windows; lint, formatting, locked dependency audit,
  reproducible workspace hashes and wheel/source builds.
- The same workflow exercises the setup workspace in a real Chromium browser,
  including both themes, three widths, 200% text, saving, failed-save recovery and
  discarding drafts. The host persistence bridge is a fixture.
- Its container job builds the image and runs local status as a non-root user with
  a read-only filesystem and networking disabled.
- [Template importer workflow](https://github.com/Sovra-AI/sovra-auth-plugin/actions/runs/49021526738):
  Sovra accepts the repository's skills and workspace.

Runtime tests use generated signing keys, actual loopback HTTP callbacks, a full
OIDC discovery/PKCE/token exchange fixture, and an actual MCP stdio session.
They exercise claim validation, refresh races, key rotation, logout failure,
callback cancellation, cluster binding and workload token rotation. No real
credentials are committed or required for those tests. Dependency auditing found
no known advisories in the locked production dependency set at that run; this is
not an independent security assessment.

## Remaining integration checks

- Register a real public client with each intended provider and verify login,
  refresh, revocation and provider-specific policy. Supabase OAuth server setup
  is documented but has not been exercised against a live project.
- Verify native credential-store behavior in the intended desktop environment;
  automated vault tests use an injected backend, not a user's real keychain.
- Exercise kubectl and TokenReview against the target cluster, including RBAC,
  projected-token audiences, TLS, ingress and authorization policy.
- Verify installation and the full journey inside the running Sovra native app.
  Import and browser tests do not substitute for that native integration check.
- Integrate the trusted principal-verification interface if replacing a host's
  native login gate. Installing sandbox skills alone does not change that gate.

Managed-cloud IAM remains with vendor credential plugins. Future SPIFFE or other
protocol adapters require their own implementation and conformance tests.
