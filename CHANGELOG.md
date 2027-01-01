# Changelog

All notable changes to Airlock are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security / hardening (follow-up review fixes)

- Native runtime: `__init` and pre-gate `__shim` set `PR_SET_DUMPABLE(0)`
  (no `/proc/1/mem` hijack); Landlock is fail-closed, handles
  REFER/TRUNCATE, requires ABI >= 3 (Linux 6.2+) with explicit
  `--disable-landlock` dev opt-out; file API writes refuse symlinks and are
  confined to the configured writable trees; root overlay mounts
  `nosuid,nodev`; failed read-only/mask remounts fail create unless
  `--allow-degraded-mounts` (read-only enforcement prefers `mount_setattr(2)`
  with a legacy remount fallback so it works inside clone-created user
  namespaces); ambient capabilities cleared; seccomp rejects
  unknown syscall names and forces `clone3` ENOSYS whenever the namespace
  argument filter is on.
- Snapshots: state/layer directories 0700 (root-only), setuid/setgid
  stripped, chmod errors propagated, SHA-256 verified downloads, tar members
  validated before extraction with size/count caps. File modes inside the
  read-only lower layer are still widened (documented reason: shared-UID forks
  without DAC capabilities over host-owned inodes); that widening is now
  confined to the root-only layer directory.
- Multi-worker: per-worker nft table name and veth prefixes, per-worker IPAM
  CIDR, Detach/GC only touch owned objects; warm-pool claim window protected
  from GC and destroy no longer removes another sandbox's map entry.
- Egress: hard per-sandbox/day byte budget shared atomically across HTTP and
  concurrent CONNECT streams (rolls over daily), CONNECT requires TLS SNI
  equal to the target host (non-TLS rejected unless explicitly enabled),
  idle timeout refreshed on activity, missing IPv6 transition prefixes
  blocked, IDNA/IPv6 host normalisation.
- Guardrails: static hard-deny unwraps common wrappers and interpreter inline
  code; default `deny-rm-root` is token-aware (no substring false positives);
  approvals bind full referenced script content and are re-verified before
  exec (oversized/unreadable scripts fail closed); sandbox tokens without a
  subject are rejected (four-eyes); LLM cache key is deterministic and
  bounded, policy timeout/model wired, per-tenant rate limit; eval report
  relabels the prompt-injection category metric honestly.
- Control plane: TLS required on wildcard binds; `policy:write` scope for
  tenant policy/egress allowlist writes; per-worker enrollment secret for
  re-registration, validated worker endpoints and no redirect following;
  `stopping` sandboxes retried/finalized by reaper; worker callbacks verify
  sandbox ownership; quota no longer double-counts in-flight creates;
  idempotent replay re-mints tokens; per-digest advisory lock for blob GC;
  compensation uses non-cancelled context; idempotency claim fencing;
  token iat/nbf checks; 5xx errors no longer echo internals; `/metrics`
  admin-only by default (`--metrics-public` opt-in); SDK audit pagination and
  CreateSandbox idempotency-key option.
- CI: required Postgres control-plane integration job and required
  privileged Docker native/worker/redteam integration job.

### Added

- Session recording: every WS exec is recorded best-effort as an asciinema v2
  cast under the worker state dir (`recordings/<sandbox>/<exec>.cast`, capped
  at 32 MiB by default, `MaxRecordingBytes` / negative to disable). Worker
  endpoints `GET /v1/sandboxes/{id}/recordings[/{execID}]`, control-plane
  proxies `GET /v1/sandboxes/{id}/recordings[/{execID}]`, CLI
  `airlock recordings ls|get` and `airlock logs <sandbox>` (replays the
  latest recording's output events).
- CLI `airlock attach <sandbox>`: interactive TTY session over the existing
  exec WebSocket (raw terminal, resize forwarding, Ctrl-] detach, exit code
  propagation). `airlock ports open|ls|close` for port forwarding.
- S3-compatible BlobStore backend (`--blob-backend s3`): hand-rolled SigV4
  signer (no new dependencies), path-style (MinIO) and virtual-host
  addressing, optional key prefix, sha256 verification on content-addressed
  reads. Local backend remains the default.
- Sandbox port forwarding: `POST/GET/DELETE /v1/sandboxes/{id}/ports` binds
  127.0.0.1:<ephemeral> on the worker and forwards into the sandbox (proxy
  mode), bounded by `MaxPortsPerSandbox` (default 8), recorded in
  `sandbox_ports` (migration 004), audited, and torn down on sandbox destroy.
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
