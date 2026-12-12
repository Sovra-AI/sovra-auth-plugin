# Human access to Kubernetes

Use this path only when the cluster administrator configured its API server to
trust your OIDC issuer and client audience. Keep the cluster's existing vendor
credential plugin for managed cloud IAM unless the administrator explicitly
configured this OIDC path. Never guess an issuer from a cluster URL.

Create a public native-client profile with `--cluster-url https://YOUR-CLUSTER`.
The cluster URL must match kubeconfig exactly. Sign in with the CLI first. Prepare
this user entry for review; do not replace the person's complete kubeconfig:

```yaml
users:
  - name: sovra-work
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: /ABSOLUTE/PATH/TO/sovra-auth
        args: [kube-credential, --profile, /ABSOLUTE/PATH/TO/work.json]
        interactiveMode: Never
        provideClusterInfo: true
```

The executable can be the installed companion's virtual-environment entry point.
Use an absolute path reviewed by the person. Kubernetes supplies
`KUBERNETES_EXEC_INFO`; the plugin checks its version, interactive flag and cluster
URL. It refuses insecure-skip-tls-verify. Only this exec command emits a token, as
required by Kubernetes; do not run it for display in chat or capture it in logs.

Version `v1beta1` is also supported when requested. For deliberate browser login
inside interactive kubectl use, add `--allow-browser` and set `interactiveMode:
IfAvailable`. Even then, the plugin only opens a browser when the actual exec input
says interaction is allowed. Noninteractive jobs must fail with a login instruction,
not hang waiting for a person. Prefer workload identity for unattended jobs.

Keep TLS CA verification and least-privilege Kubernetes RBAC. Authentication does
not grant permissions. Do not grant cluster-admin to make a failed operation work.
The runtime does not read or execute commands from an imported kubeconfig.

For in-cluster workloads, use projected, short-lived service-account tokens with
an explicit audience. The workload verification guide explains TokenReview and
rotation. Never copy a person's refresh token into a Pod or Kubernetes Secret.
