# Security Policy

## Supported versions

Security fixes target the latest v0.1.x release on `main`.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub Security
Advisories for this repository ("Security" -> "Report a vulnerability") rather
than opening a public issue with exploit details. Include:

- affected version/commit and environment (kernel, container runtime, modes),
- a minimal reproduction or proof of concept,
- expected vs. actual behavior, and the security impact.

We will acknowledge the report, investigate, and coordinate disclosure.

## Security model and scope

Airlock's native sandbox tier shares the host kernel and the worker runs as
root in its VM/host. It is intended for workloads within one trust domain;
cross-tenant hostile isolation requires separate workers/VMs or a future
stronger-isolation tier. LLM review and static guardrails are risk signals and
approval triggers, not security boundaries.

The fixed development API key, `dev-worker-token`, plaintext loopback HTTP,
and local BlobStore are development defaults and must not be used in
production. Known limitations are documented in
[docs/threat-model.md](docs/threat-model.md).
