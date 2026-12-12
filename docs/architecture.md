# Authentication boundaries

This repository was generated from `Sovra-AI/sovra-plugin-template`. The plugin
contains skills and a sandbox workspace; the companion Python runtime owns
authentication. Sandbox state, chat, model tool results and logs never contain
passwords, private keys, access tokens, refresh tokens or ID tokens.

## Deployment modes

| Use case | Identity source | Trust boundary |
| --- | --- | --- |
| One person on one computer, offline | Operating-system account | That OS account; a local display name is not an authentication factor |
| A person using Supabase, Keycloak, Entra or another OIDC server | Browser authorization code + S256 PKCE | Configured issuer, public client ID, nonce and signed ID token |
| kubectl accessing an OIDC-enabled cluster | ExecCredential v1/v1beta1 | Explicit cluster URL and audience; no kubeconfig command execution |
| A shared service deployed in Kubernetes or elsewhere | Validated bearer access token | Resource audience, trusted issuer and explicit authorization policy |
| A Kubernetes workload calling a service | Projected service-account token and TokenReview | Configured cluster, audience, namespace and service-account allowlist |
| Managed cloud cluster with vendor-specific IAM | Existing supported vendor credential plugin | Vendor's official flow; never reinterpret its credential as a local identity |
| SPIFFE/SPIRE, SAML, LDAP or a future provider | Explicit adapter or federation through the chosen IdP | No fallback to unverified claims or locally named accounts |

The last two rows are compatibility boundaries, not claims that every vendor
protocol is reimplemented. SAML/LDAP federation belongs in the identity provider.
Human login must not impersonate workload identity. Installation does not connect
to a server, change kubeconfig, deploy infrastructure or enable tracking.

## Local identity

Local use needs no new app password, server, or Internet connection. OS login,
screen locking, separate OS accounts and full-disk encryption protect the machine.
People sharing one OS account share its trust; plugin profiles cannot isolate them.
A local identity is never accepted by a remote service as proof of authentication.

## Desktop server login

Only a person chooses a provider profile. Discovery must exactly match the issuer;
HTTPS is required except for explicitly enabled loopback development. Discovered
endpoints cannot downgrade HTTPS, contain credentials or cause redirects. Requests
and response bodies have limits and deadlines. Only asymmetric signing algorithms
are permitted. The client verifies issuer, audience, authorized party, signature,
expiry, issued-at, nonce and access-token hash when present. Account identity is
the issuer/subject pair; email never links accounts automatically.

Login uses the system browser, not an embedded password form. Each attempt owns a
random state, nonce, PKCE verifier and bounded loopback callback. Invalid callbacks
must not consume an attempt. Cancellation, timeouts and duplicate callbacks cannot
produce a session. A client secret or Supabase service-role key is never needed.

Credentials persist only in an approved OS credential-store backend; there is no
plaintext fallback. If unavailable, explain the recovery path. Profile configuration
is public metadata, stored with owner-only filesystem permissions. Refresh operations
must serialize per profile and replace rotated refresh tokens atomically in one
credential-store item. An invalid grant removes the stale credential. Tokens are
bound to the complete profile, so editing issuer, client or cluster cannot reuse them.

Logout removes local credentials even if remote revocation fails, and reports the
difference. It does not promise to close the provider's browser session. Status and
MCP responses expose only safe identity metadata. Credential output is restricted to
the explicit Kubernetes exec interface, where the consuming program requires it.

## Services and workloads

A shared server has no global current user and never trusts a client-supplied
identity, local session, forwarded-user header or decoded-but-unverified JWT.
ID tokens authenticate the desktop client; access tokens authorize a resource.
Every request validates the resource audience and uses explicit subject/scope
policy. Tenant and object-level authorization remain the consuming application's
responsibility, with issuer and subject available as stable principal fields.

Kubernetes workloads use short-lived projected tokens, re-read after kubelet
rotation. TokenReview checks token validity and bound-object revocation. Service
accounts have narrowly scoped RBAC; examples never grant cluster-admin. Pods run
non-root, with read-only root filesystems and no automatic service-account mount
unless workload verification is explicitly configured. TLS termination, network
policy, rate limiting and provider availability are deployment responsibilities.

## Sovra host boundary

Today's sandbox API does not replace Sovra's native login gate. Installing this
plugin provides its workspace, skills and companion authentication interfaces.
Hosts wanting to use the plugin as their app login must integrate the documented
principal-verification interface outside the untrusted workspace. This repository
does not claim an installed skill alone changes the native gate.

## Verification

See [recorded evidence and remaining integration checks](verification.md).

Exercise actual browser callback requests and signed JWTs, not mocked success
flags. Cover wrong issuer/audience/nonce/signature, expiry, duplicate parameters,
provider key rotation, refresh races, invalid grants, profile changes, cancellation,
noninteractive Kubernetes calls, wrong clusters, unavailable keychain, local/offline
use, shared-service isolation and workload token rotation. CI runs independently of
the Sovra app build. Provider fixtures must be distinguished from live deployments.
