# Agent guidance

Read [docs/agent-assisted-deployment.md](docs/agent-assisted-deployment.md) and [docs/technical-reference.md](docs/technical-reference.md) before assisting with deployment.

- Treat discovery, planning, Azure provisioning, tenant mutation, policy enforcement, and cleanup as separate authority boundaries.
- Do not infer ownership from a display name. Preserve reused and unmanaged objects.
- Never print or persist access tokens, credentials, certificate private material, pre-shared keys, or real `.azure` environment contents.
- Do not enable Graph beta features, forwarding, TLS inspection, broad Intune assignment, Conditional Access, remote-network execution, or tenant cleanup without explicit administrator approval.
- Follow the local guide's authentication and target checks for both service contexts. Verify the Azure cloud and use exact-ID receipts.

Maintainers can use the shared `azd-maintain` skill from `azd-reference` if installed.
