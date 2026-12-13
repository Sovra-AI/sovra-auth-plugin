# Connect a sign-in server

For the native first-screen experience, start with
[Sign in with your own service](../../docs/advanced-sign-in-guide.md).
The instructions below are for operators configuring the standalone companion.

1. Install the companion from the reviewed public repository and run `uv sync --locked`.
2. Obtain the provider's exact issuer and a public native client ID. Never obtain
   a client secret, Supabase service-role key or signing key for the desktop app.
3. Register `http://127.0.0.1:45876/callback` as the redirect URI. Configure another
   fixed port when needed. Port 0 is for providers supporting variable loopback ports.
4. Run `uv run --locked sovra-auth configure --output work.json --name work --issuer HTTPS-ISSUER --client-id PUBLIC-ID`.
   The command refuses to overwrite an existing file. Configuration contains no credentials.
5. Run `uv run --locked sovra-auth login --profile work.json`. Complete the provider's
   login, MFA or passkey step in the system browser. Ctrl+C cancels the CLI attempt.
6. Use `status --profile work.json` to verify, or `logout --profile work.json` to remove
   local credentials. Provider revocation and browser sign-out are separate results.

For Supabase, enable its OAuth server feature (currently beta), configure and
implement its login/consent authorization page, use asymmetric signing keys, and
register a public client with client authentication `none`. The usual issuer is
`https://PROJECT.supabase.co/auth/v1`; self-hosted deployments use their configured
issuer. Follow Supabase's current OAuth server guide, not a first-party password
API example. The runtime requests `openid profile email`, code flow and S256 PKCE.

If the provider needs `offline_access` to issue refresh tokens, add
`--scope offline_access` when creating the profile after explaining persistence.
Refresh tokens are stored only in the OS credential store. A locked or missing
credential store is an error; do not work around it with plaintext files.

For a development IdP on loopback, explicitly add `--allow-loopback`. Never use
that option to send credentials to a remote cleartext URL. Corporate certificate
requirements should be handled with a trusted system certificate deployment;
TLS verification is never disabled. Environment proxy settings are not silently used.

The MCP companion can be started with:
`uv run --locked sovra-auth mcp --transport streamable-http --profile work.json`.
Add `http://127.0.0.1:9475/mcp` in Sovra Connections. Other clients can use stdio by
omitting the transport flag. Stop the process when it is no longer needed.

The saved profile is bound to issuer, client, algorithms, scopes and cluster.
Changing those settings cannot reuse old credentials. Sign out with the original
profile before replacing it; otherwise its old keychain item remains until removed
using that original profile. No automatic account linking by email occurs.
