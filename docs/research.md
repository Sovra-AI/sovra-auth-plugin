# Design sources

Reviewed 2026-12-12. These sources inform the design; they do not imply certification
or that all integrations have been exercised against live provider accounts.

- [RFC 8252 — native apps](https://www.rfc-editor.org/rfc/rfc8252.html): external
  browser, public clients, PKCE, loopback callbacks.
- [RFC 9700 — OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html):
  redirect protection, refresh-token rotation and audience restrictions.
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation):
  issuer, audience, nonce, lifetime and signature validation.
- [Supabase OAuth server setup](https://supabase.com/docs/guides/auth/oauth-server/getting-started):
  public client registration, consent UI and asymmetric signing keys. Currently beta.
- [Supabase OAuth flows](https://supabase.com/docs/guides/auth/oauth-server/oauth-flows):
  code exchange, refresh and OIDC claims.
- [Kubernetes authentication](https://kubernetes.io/docs/reference/access-authn-authz/authentication/):
  exec credentials, interactiveMode, cluster information and OIDC authentication.
- [ExecCredential v1](https://kubernetes.io/docs/reference/config-api/client-authentication.v1/):
  exact input/output API and expiration fields.
- [Service accounts](https://kubernetes.io/docs/concepts/security/service-accounts/):
  TokenRequest, projected rotating tokens and risks of permanent token Secrets.
- [Projected volumes](https://kubernetes.io/docs/concepts/storage/projected-volumes/):
  audience binding and kubelet rotation.
- [SPIFFE Workload API](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/):
  a separate workload identity boundary and adapter direction.
- [joserfc JWT validation](https://jose.authlib.org/en/guide/jwt/):
  signature verification and explicit required-claim validation.
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html):
  authentication assurance and session considerations. Local OS identity is not
  represented as a NIST remote-authentication assurance level.
