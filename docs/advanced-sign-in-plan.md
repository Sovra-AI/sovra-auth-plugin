# Advanced sign-in: delivery requirements

This work is active. Existing importer and protocol tests do not establish that
people can sign in from Sovra's first screen. Do not mark the work complete until
the native journey, trusted plugin integration and provider flows are verified.

## User journey

The first screen offers local use and **Advanced sign-in** without requiring plugin
installation or an existing session. The separately maintained authentication
plugin must be shipped with its trusted host adapter. The form asks which service
holds the person's account, then shows only relevant connection details with
examples and instructions for finding them. A supplied organisation setup can
prefill public fields, but must be reviewed before connection.

Use one primary action, **Connect and sign in**. Validate fields beside their
labels; check provider discovery and signing keys before opening the browser.
Show checking, browser waiting, connected, cancelled and recoverable failure
states. Preserve public drafts; never persist passwords in workspace state.
A browser success page alone cannot mark the app signed in: the trusted runtime
must verify identity, store credentials and return a bound principal. Cancelling,
switching providers or choosing local mode invalidates an outstanding attempt.
Sign-out clears the selected session and explains browser-session differences.

## Provider research and distinctions

- Supabase OAuth server: project URL plus registered public client ID; derive
  `/auth/v1` issuer, use authorization code/S256 PKCE, configured callback and
  asymmetric signing. The project must enable OAuth server and provide consent UI.
  This differs from ordinary Supabase Auth, which uses a project URL and publishable
  key and has separate login/MFA/session APIs. Never accept service-role keys as a
  substitute. [Supabase registration](https://supabase.com/docs/guides/auth/oauth-server/getting-started),
  [PKCE sessions](https://supabase.com/docs/guides/auth/sessions/pkce-flow).
- Google account / Workspace: a Desktop application client ID registered through
  Google Cloud, external browser and loopback callback. This is not Firebase or
  Identity Platform project login. Keep any provider-specific parameters in its
  adapter. [Desktop OAuth](https://developers.google.com/identity/protocols/oauth2/native-app).
- Google Cloud Identity Platform / Firebase: project configuration, public API key,
  optional tenant and project-specific identity verification. ID tokens are bound
  to the project, not the Google account issuer. These must have a separate adapter;
  do not present a Google OAuth preset as Firebase support.
  [REST API](https://docs.cloud.google.com/identity-platform/docs/use-rest-api),
  [ID token verification](https://firebase.google.com/docs/auth/admin/verify-id-tokens).
- Azure / Microsoft Entra workforce: application ID and exact directory tenant ID,
  tenant-specific v2 issuer. Public, US Government and China authority hosts are
  distinct. Do not use `common` or `organizations` as an exact trusted issuer.
  Register a desktop redirect; Microsoft documents a manifest edit for HTTP
  127.0.0.1 redirects. Explain this prerequisite instead of letting a mysterious
  mismatch fail after login. External ID/customer tenants are a distinct option.
  [Desktop configuration](https://learn.microsoft.com/en-us/entra/identity-platform/scenario-desktop-app-configuration),
  [Redirect restrictions](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url).
- Other OIDC: exact HTTPS issuer and public client ID; discover endpoints, enforce
  PKCE and signed identity checks. Support provider-specific adapters without
  weakening validation for every provider.

A cloud subscription ID, database connection string, service-account JSON or admin
key does not identify a human login. The form must catch common wrong inputs and
explain what is needed. Authentication does not by itself connect databases,
provision infrastructure, configure Kubernetes RBAC or grant access to cloud APIs.

## Verification needed

1. Provider-specific field parsing, wrong credential rejection, endpoint derivation
   and exact tenant binding, with regression tests before implementation.
2. Real local HTTP fixtures for discovery, browser callback, token exchange,
   refresh, cancellation and failures for each implemented protocol.
3. First-screen and account-menu native entry paths, with no installation prerequisite.
4. Clickable and skill entry paths use the same validation and trusted runtime.
5. Native Development MCP checks plus headless tests at minimum/wide windows,
   both themes and 200% text; keyboard focus, labels and draft recovery.
6. Standalone plugin CI and the harness's required `cargo xtask ci` gate. Live
   accounts and deployment checks must be reported separately from fixtures.
7. Publish plugin changes to its existing public template-derived repository;
   preserve the alpha server-login work and review host changes in its worktree.

## Direct discovery observation (2026-12-13)

Public unauthenticated discovery requests to Microsoft's public, government and
China clouds succeeded. The `login.chinacloudapi.cn` alias returned an issuer on
`login.partner.microsoftonline.cn`; use that canonical issuer in the China preset
to retain exact validation. This is discovery evidence, not a successful tenant
login. [Microsoft national clouds](https://learn.microsoft.com/en-us/entra/identity-platform/authentication-national-cloud).

Supabase email code behavior depends on the project's email template; requesting
an OTP does not guarantee a numeric code instead of a magic link. Google Identity
Platform may return an MFA pending credential rather than a completed session.
Direct project adapters must model these as intermediate states, never successful
login. [Supabase OTP](https://supabase.com/docs/reference/javascript/auth-signinwithotp),
[Identity Platform password response](https://docs.cloud.google.com/identity-platform/docs/reference/rest/v1/accounts/signInWithPassword).


### Direct project authentication checkpoint

The direct adapters now distinguish public Supabase project keys and Firebase
Web API keys from OAuth client IDs. They verify tokens through authenticated
provider user endpoints before inspecting issuer, audience, tenant, expiry and
subject. MFA challenges stay in memory and no credentials are saved until the
second step completes. Public saved connection details never establish identity.

The native host now accepts direct project credentials over private stdio and
requests a bounded TOTP response when needed. Native password and verification
controls still require end-to-end verification. Phone MFA, CAPTCHA, passkeys and
recovery are outstanding;
these adapters must not be advertised as universally usable until those journeys
are implemented and verified with real configured test projects.

Sign-out removes local credentials before attempting remote revocation. Supabase
uses the local-session scope so other devices remain signed in. Existing access
JWTs may remain valid until expiry. Firebase remote refresh-token revocation
requires administrative authority; a public desktop client does not request it.
Sources: [Supabase sign-out](https://supabase.com/docs/reference/javascript/auth-signout),
[Firebase session management](https://firebase.google.com/docs/auth/admin/manage-sessions).


### Recovery and error handling

Direct project recovery requests a provider-generated password reset email. It
never returns reset tokens or creates a signed-in session, and Firebase's unknown
email response produces the same public message as an accepted request. Supabase
retains the configured Site URL; Firebase retains its configured email handler.

Documented error codes select fixed messages for wrong credentials, email
confirmation, MFA, expiry, throttling and unavailable services. Raw response text
is never reflected into UI or model-visible output. Definitive token revocation
removes the saved credential; transient failures leave it available for retry.

Sources: [Supabase errors](https://supabase.com/docs/guides/auth/debugging/error-codes),
[Supabase recovery](https://supabase.com/docs/reference/javascript/auth-resetpasswordforemail),
[Supabase API schema](https://github.com/supabase/auth/blob/master/openapi.yaml),
[Firebase REST recovery and errors](https://firebase.google.com/docs/reference/rest/auth).


Cancellation cleanup compares the exact saved session while holding its profile
lock. If another login or refresh replaced it, cleanup leaves that newer session
alone. An explicit user-requested sign-out remains a separate operation. This
prevents an older native attempt from deleting credentials owned by a later one.

Entra presets request `offline_access` alongside identity scopes, as required by
[Microsoft's scope documentation](https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc).
This allows provider-approved renewal of a saved sign-in; it grants no cloud
management scopes. Existing sessions remain subject to tenant policy and revocation.
The authorization-URL regression checks this scope in all three Microsoft clouds.

### macOS nested signing

A local signing probe with the 62fab95 standalone directory failed because
`Contents/MacOS/sovra-auth/_internal/keyring/compat/__init__.py` was treated as
unsigned nested code. macOS packaging therefore uses PyInstaller's app bundle
layout, which separates resources and code, and tests signing/strict recursive
verification inside a host-shaped bundle. See [PyInstaller's macOS layout](https://pyinstaller.org/en/stable/usage.html)
and [Apple's nested signing requirements](https://developer.apple.com/library/archive/technotes/tn2206/).
Ad-hoc signing checks do not prove Developer ID signing or notarization.
