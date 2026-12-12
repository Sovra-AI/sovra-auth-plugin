# Protect a shared service

Use a distinct resource audience, never the desktop client ID. The issuer's access
token must target that resource. A shared verifier has no global signed-in user:
all requests present and validate their own bearer access token.

```sh
uv run --locked sovra-auth serve --profile work.json --audience sovra-api \
  --required-scope identity:read --allowed-host localhost
```

`GET /v1/identity` requires `Authorization: Bearer ...` and returns a verified
principal, not a token. `/healthz` is a minimal unauthenticated health check.
Optional `--allow-subject` values restrict the allowed issuer subjects. Downstream
applications must still enforce tenant, role and object-level authorization using
the verified issuer/subject, not display names or email addresses.

A reverse proxy should provide HTTPS, request rate limits and deployment-specific
network policy. Bind beyond loopback only with `--behind-tls-proxy` and explicit
`--allowed-host` entries. Forwarded-user headers are never authentication. Do not
expose the verification service directly over public HTTP or enable wildcard CORS.
No bearer token should be copied into chat, logs, shell history or configuration.

# Kubernetes workload verification

Use a dedicated reviewer service account with only `create` on
`authentication.k8s.io/tokenreviews`. Mount its projected token and the cluster CA.
Run:

```sh
uv run --locked sovra-auth serve-workload \
  --api-server https://kubernetes.default.svc \
  --ca-file /var/run/secrets/kubernetes.io/serviceaccount/ca.crt \
  --reviewer-token /var/run/secrets/kubernetes.io/serviceaccount/token \
  --audience sovra-workloads \
  --allow-account system:serviceaccount:YOUR-NAMESPACE:YOUR-WORKLOAD \
  --allowed-host localhost
```

Callers obtain projected tokens for `sovra-workloads`. The reviewer token itself
must target the Kubernetes API server. The runtime re-reads it on every request,
so kubelet rotation is honored. TokenReview checks authentication, expected audience,
object revocation and the explicit service-account allowlist. Failure is closed;
there is no fallback to locally decoded claims or a human desktop session.

Run containers non-root, with a read-only root filesystem, dropped capabilities,
resource limits, restricted ingress and explicit outbound access to the issuer or
API server. Ordinary human-token verification needs no service-account token:
set `automountServiceAccountToken: false`. Workload mode requires only its explicitly
mounted reviewer token. Never create permanent service-account token Secrets.

SPIFFE/SPIRE and cloud workload federation are separate adapter directions, not
features silently emulated by this runtime. Use their supported identity agents or
federate through the configured identity provider. Do not trade away workload
attestation for a static shared secret.
