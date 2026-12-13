# Sovra authentication plugin

Local use without a new account, or browser sign-in through your own OpenID Connect
provider. Includes Kubernetes client credentials and resource/workload verification
for services. Created with the official [Sovra plugin template](https://github.com/Sovra-AI/sovra-plugin-template).

**Integration preview:** automated validation passes on Linux, macOS and Windows,
including 121 runtime/security tests, dependency auditing, workspace browser checks,
container checks and Sovra import validation. See [verification evidence](docs/verification.md).
Live providers, production clusters and the native host login gate still require
integration verification before production deployment.

## Add the plugin

The planned native **Advanced sign-in** integration bundles the trusted companion
before sign-in, so it requires no account or manual plugin installation. Its
first-screen flow is in [native integration PR #94](https://github.com/Sovra-AI/SovraHarness/pull/94)
and has passed a live local Supabase sign-in journey. Other providers and installed
packages still need verification. The installation steps below add the
optional workspace and skills to an existing Sovra installation.

See [Sign in with your own service](docs/advanced-sign-in-guide.md) for the native
screen walkthrough and the connection details each service needs.

In Sovra, open **Plugins → Add from GitHub**, paste
`https://github.com/Sovra-AI/sovra-auth-plugin`, review it, then turn it on.
Open its **Set up local or server sign-in** workspace or choose a skill:

- **Check my sign-in** — local mode or safe account status.
- **Sign in with my server** — Supabase or another OIDC provider.
- **Connect my Kubernetes account** — an explicitly configured OIDC cluster.
- **Run authentication for a service** — resource or workload verification.
- **Remove authentication tools** — sign out and clean up the chosen setup.

The workspace saves public setup choices only. It does not handle credentials.
Installing a sandbox plugin cannot replace Sovra's native login gate. The companion
runtime below provides the trusted authentication interfaces for host integrations.
See [architecture and trust boundaries](docs/architecture.md).

## Run the companion

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```sh
git clone https://github.com/Sovra-AI/sovra-auth-plugin
cd sovra-auth-plugin
uv sync --locked
uv run --locked sovra-auth status
```

Without a profile, this reports the current OS user's local mode. It needs no
server, password, Internet connection or keychain. Local identity grants no remote
access. Separate OS accounts provide separation between people on one computer.

For server login, register a **public native client** with your provider and allow
`http://127.0.0.1:45876/callback`. Configure only public metadata:

```sh
uv run --locked sovra-auth configure --output work.json --name work \
  --issuer https://YOUR-PROJECT.supabase.co/auth/v1 --client-id YOUR-PUBLIC-CLIENT-ID
uv run --locked sovra-auth login --profile work.json
uv run --locked sovra-auth status --profile work.json
uv run --locked sovra-auth logout --profile work.json
```

Your password stays on the provider's browser page. Credentials go to the OS
credential store, with no plaintext fallback. Add `--scope offline_access` during
configuration if your provider requires it to issue refresh tokens and you want
that behavior. Refresh is serialized per profile. A provider that does not issue
a fresh ID token on refresh requires a new browser login for Kubernetes access.

Supabase requires its OAuth server feature, a browser login/consent page and
asymmetric signing keys. An ordinary project URL or service-role key alone is not
a desktop client registration. Read the [server setup guide](skills/auth-sign-in/setup-guide.md).

## Connect the safe tools

For Sovra's URL-based Connections screen:

```sh
uv run --locked sovra-auth mcp --transport streamable-http --profile work.json
```

Add **Sovra authentication** at `http://127.0.0.1:9475/mcp`. Omit `--profile` for
local-only status. The listener is loopback-only, with the MCP SDK's Host/Origin
checks. Programs under the same OS account share its trust; prefer stdio when your
client supports it:

```sh
uv run --locked sovra-auth mcp --profile /absolute/path/work.json
```

The MCP tools are `authentication_status`, `sign_in` and `sign_out`. They never
return credentials. The profile is chosen by the operator at startup, not by a
model-supplied path. No program starts automatically when the plugin is installed.

## Kubernetes and services

- [Human Kubernetes access](skills/auth-kubernetes/kubernetes-guide.md): versioned
  ExecCredential output bound to a configured cluster, with explicit interaction.
- [Shared services and workload identity](skills/auth-service/service-guide.md):
  distinct API audiences, stateless request verification and TokenReview.
- [Research sources](docs/research.md): RFCs, Supabase, Kubernetes, SPIFFE and JOSE.

Managed cloud clusters can retain their official AWS, Azure or Google credential
plugins. This runtime does not execute kubeconfig commands, reimplement every IAM
protocol, issue its own passwords, or turn local profiles into server identities.

## Advanced sign-in work in progress

Provider presets are available to the companion's `configure` command:

```sh
uv run --locked sovra-auth configure --output work.json --name work \
  --provider supabase --address https://YOUR-PROJECT.supabase.co \
  --client-id YOUR-PUBLIC-CLIENT-ID
```

Other presets are `google` (Desktop app client ID), `entra` (application ID plus
`--tenant` directory ID and optional `--cloud public|government|china`), and `oidc`
(exact issuer in `--address`). These configure browser OIDC login; they do not yet
expose ordinary Supabase project-user login or Firebase/Identity Platform.
The direct-project adapters and their MFA/session tests are implemented, and
the host protocol accepts private native password/MFA input. Two focused native
headless journey tests, the full host gate and a live local Supabase native journey
pass. Installed-package and other-provider journeys remain unverified.
Password reset email requests use the provider's configured recovery
page. Phone-only MFA, CAPTCHA and passkeys require additional flows;
unsupported verification never produces a signed-in session.

The `host` command is a versioned stdio interface under development for the
bundled native integration. It is not a public network service or an installation
shortcut. The first-screen experience is not delivered yet. See the
[full delivery requirements and research](docs/advanced-sign-in-plan.md).

The native-runtime CI jobs build standalone companion archives, so installed
users will not need Python. These are development artifacts; copying the entire
bundle into Sovra's installer and verifying the installed journey is still required.
See `scripts/build_runtime.py` and the native runtime workflow jobs.

## Development

```sh
uv sync --locked
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked python scripts/package.py
git diff --exit-code -- sovra-workspace.json
uv build
```

Tests use generated signing keys and local fixtures, never real accounts. The
inherited template workflow checks the plugin with Sovra's importer. See CI for
platform results; a local protocol fixture is not proof of live Supabase or cloud
cluster interoperability. [MIT license](LICENSE).

Project account recovery can request the provider's password-reset email without
opening the credential store or signing anyone in. It uses the project's existing
recovery page and email settings. Known failures explain the next step without
echoing server responses. CAPTCHA-protected recovery still needs a configured
browser flow; the plugin never bypasses that protection.

Microsoft Entra connections request permission to renew a saved sign-in, so an
expired token can be refreshed without another browser visit when tenant policy
allows it. This does not request access to manage cloud resources.

The macOS companion is a nested `sovra-auth.app` bundle. Its CI verifies both
private command-line operation and signing inside the host application's layout.
Windows and Linux retain their standalone directory bundles.

### Supabase running in local Docker

The Supabase project adapter accepts `http://127.0.0.1:54321` and
`http://[::1]:54321` for a service on this computer. Use its public publishable
or legacy anon key and an account created in that local project. It does not
require a hosted Supabase account. Other HTTP hosts, including LAN addresses,
are rejected; remote projects still require HTTPS. Redirects are never followed.
