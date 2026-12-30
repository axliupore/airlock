# Changelog

All notable changes to Airlock are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Red team suite expanded from 27 to 45 cases: 40-syscall seccomp matrix,
  clone/unshare/setns namespace-flag matrix, socket domain/type filter matrix,
  Landlock operation matrix, `/proc` masking and `/proc/sys` read-only checks,
  device allowlist/mknod, rlimits and fd exhaustion, host env/PID/fd
  isolation, uid_map/gid_map write denial, seccomp inheritance in threads and
  children, SysV IPC/UTS isolation, warm-pool claim isolation, snapshot
  extraction traversal/symlink/hardlink/setuid checks, 26 reserved IP-range
  proxy rejections, CONNECT port/tunnel policy, UDP/IPv6 no-egress checks and
  a 27-case guardrail bypass matrix.
- Worker now embeds a policy-aware egress proxy by default; control plane adds
  `/internal/egress/resolve` and `/internal/egress/events` for per-sandbox
  policy resolution, daily quota enforcement, audit, `usage_daily` and
  Prometheus metrics.
- Demo scripts 05–08 (Go SDK tour, resource limits, MCP stdio, network
  isolation) and repository hygiene files (CONTRIBUTING, SECURITY,
  .gitattributes).
- Control-plane integration auth-matrix test for internal endpoints.

### Fixed

- Standalone `egress-proxy` now exits on SIGINT/SIGTERM by closing its
  listener when the context is cancelled.
- Plain-HTTP egress proxy now reports `egress_allowed` with metered bytes even
  when the client closes the response early.
- Go baseline aligned on Go 1.26 across `go.mod`, README and CI/Dockerfile;
  fake-IP DNS (198.18.0.0/15) rejection caveat documented.

### Changed

- README restructured around a short hook/quickstart, demo table and concise
  capability, security and performance sections.

## [v0.1.0] - 2026-12-30

First public milestone: a self-contained Linux sandbox runtime and Agent
execution platform in Go.

### Added

- **Native sandbox engine** (`internal/native`, `cmd/airlock-sandbox`):
  user namespace + overlayfs (`userxattr` init mode and host pre-mount
  fallback), `__init` PID 1 supervisor and `__exec` shim over
  `SOCK_SEQPACKET` + `SCM_RIGHTS`, cgroup v2 limits/OOM handling/per-exec
  child cgroups, pure-Go seccomp BPF profiles with argument filters, Landlock
  write restrictions, per-sandbox loop/tmpfs disk quota, PTY, file API with
  `RESOLVE_IN_ROOT`/no magic links, masked `/proc`, capability clearing.
- **Worker** (`cmd/airlock-worker`, `internal/worker`): warm pool with claim
  and replenish, cold create fallback, WS exec streaming (`stdin/resize/
  signal`, `stdout/stderr/error/exit`), worker file/snapshot/snapshot-layer
  APIs, CP registration/heartbeat/reconcile agent, lease fencing, GC.
- **Control plane** (`cmd/airlockd`, `internal/control`): Postgres store +
  migrations, API key auth/scopes, tenant quotas, idempotent create,
  scheduler (warm-first + capacity score), leases with epoch fencing,
  Reconcile/reaper, audit (append-only), metrics/Prometheus, trace propagation,
  Ed25519 sandbox/internal/worker tokens, local BlobStore.
- **Network and egress**: per-sandbox netns + veth + /30 IPAM, nftables guard
  allowing only the host proxy port and dropping direct/forwarded traffic,
  HTTP/HTTPS CONNECT egress proxy with allowlist, metadata/private/loopback IP
  rejection, DNS-rebinding-safe pinned dialing, byte/connection quotas,
  audit/metrics; `cmd/egress-proxy` standalone binary.
- **Guardrails and approvals**: shell AST static rules with 8 risk tags and
  immutable hard denies, strict YAML/JSON policy engine, fail-closed
  OpenAI-compatible LLM reviewer with prompt-injection delimiters and
  success-only cache, atomic one-time approval consumption, distinct-approver
  enforcement (`403 self_approval_forbidden`), approval expiry/reap, policy/
  approvals/audit/decisions APIs, `airlock` CLI, 250-sample evalset + Wilson CI
  report (`docs/guardrail-eval.md`: miss 4/150 = 2.7%, benign FPR 2/100 = 2.0%,
  injection bypass 0/20).
- **Snapshots and fork**: freeze + syncfs + tar/xattr/zstd upper archive into
  content-addressed BlobStore + manifest; whiteout/xattr/ACL preserving
  extraction; shared read-only lower cache with shared snapshot UID mapping;
  parallel fork on one worker, quota reservation, per-snapshot concurrency
  limit (2), refcount triggers, tombstone `active -> deleting -> deleted`
  GC and offline worker layer purge via reconcile.
- **MCP and demo agent**: `airlock-mcp` with 8 sandbox tools (no approval
  tools) over stdio/SSE; OpenAI-compatible `examples/agent` with tool loop,
  output injection filter, and offline deterministic demos for data analysis,
  injection block, approval flow, and fork-parallel; demo scripts and sample
  data under `scripts/demo/`.
- **Hardening evidence**: 27 redteam tests (`redteam/`), chaos tests
  (`tools/chaos/`), 500-iteration leak test, full benchmark matrix
  (`benchmarks/results.json`, `benchmarks/chart.svg`, `benchmarks/fork/`).
- **Packaging**: README quickstart, `docs/threat-model.md`,
  `docs/protocol.md`, ADRs 0001–0004, `deploy/Dockerfile.worker`,
  `docker-compose.yml` (split-worker-container profile), `scripts/dev-up.sh`,
  `scripts/setup-container.sh`, `scripts/ci-vm.sh`, GitHub Actions CI,
  MIT LICENSE.

### Known limitations

- Native tier shares the kernel; use separate workers/VMs or future
  gVisor/Firecracker tiers for hostile multi-tenancy.
- Snapshot is filesystem-only (no memory/CRIU); requires a state filesystem
  supporting device whiteouts (ext4/xfs).
- Local blob store only in v0.1 (no MinIO/S3 integration yet).
- LLM guardrails are risk signals, not a security boundary; no semantic file
  content review; guardrail eval has 4 known malicious misses.
- Allowlisted egress domains can receive exfiltrated data (metered/audited, see
  threat model).
- Public demo GIF is a rendered terminal animation of actual demo transcripts;
  full screen recording is planned for the next milestone.
