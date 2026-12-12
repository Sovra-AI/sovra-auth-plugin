# Deployment examples

Review these files; nothing is automatically applied. They intentionally contain
placeholders and no secrets. Build the Dockerfile in your build system, scan it,
publish it to your registry and pin the tested image digest in `service.yaml`.
Pin the Python base image digest in your release build too; the development
Dockerfile follows the maintained Python 3.12 slim tag.

Create a ConfigMap named `sovra-auth-public-profile` containing `profile.json`
with public issuer/client settings. Set a distinct resource audience, required
scopes and hostname. Put the ClusterIP service behind an HTTPS ingress with rate
limits. Add NetworkPolicies for your ingress controller, DNS, and the specific
identity-provider egress your cluster permits; provider IPs vary, so this example
does not claim a generic allow-all policy provides isolation. Use TLS or an
appropriate authenticated/encrypted service mesh on untrusted internal networks.

The ordinary verifier has no service-account credentials and no keychain. It
keeps no user sessions across requests. Replicas independently cache public keys
for five minutes; unknown-key verification can refresh at most once per 30 seconds.
The health probes establish process reachability, not provider availability.

For TokenReview mode, use the optional narrow RBAC, configure `serve-workload`,
mount a projected reviewer token targeting the Kubernetes API and the cluster CA,
and name the allowed caller accounts and resource audience. Caller workloads need
their own projected token for that resource. Do not create permanent token Secrets.
Projection paths may be atomic symlinks; the runtime reopens them on each request.

No deployment is performed by installing this plugin. Real ingress, provider and
cluster verification are operator-specific steps, separate from fixture tests.
