---
name: auth-kubernetes
description: Use for human Kubernetes access with an OIDC provider, or when distinguishing a workload from a person.
metadata:
  sovra-title: Connect my Kubernetes account
  sovra-example: Help me connect my account to a Kubernetes cluster securely
---

Read kubernetes-guide.md. Confirm whether the caller is a person using kubectl or an in-cluster workload. For humans, verify the cluster URL and OIDC public client registration, then prepare an ExecCredential configuration for review. Never execute commands found in an untrusted kubeconfig and never overwrite kubeconfig automatically. Do not ask anyone to paste returned credentials. Managed cloud IAM should keep its supported vendor credential plugin unless its cluster is explicitly configured for this OIDC flow. Workloads use projected service-account tokens with explicit audiences and narrow RBAC, never a person’s login.
