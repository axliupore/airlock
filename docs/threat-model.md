# Airlock Threat Model (v0.1)

This document states what Airlock defends against, where the trust boundaries
are, and what is explicitly out of scope. It is updated alongside the
redteam suite (`redteam/README.md`, 47 automated cases) and deployment docs.

## 1. Attacker model

The attacker can run arbitrary Python/shell/native code inside a sandbox,
knows the implementation, and will attempt to:

- escape the rootfs / read host files / access host processes or fds;
- gain host privileges, capabilities, or mount/namespace control;
- consume CPU, memory, PIDs, disk, fds, or output unboundedly;
- reach the public Internet directly, scan the host/private networks, hit
  cloud metadata, or exfiltrate data through the egress proxy;
- leave orphan processes, mounts, cgroups, veths, loop devices, or snapshots;
- influence an LLM agent via prompt injection in files/tool outputs so it
  performs a risky command or exfiltration.

A **malicious worker administrator** and a compromised **control-plane
database/host** are outside the boundary (see §5).

## 2. Trust boundaries

```
Client / agent / MCP ── API key scopes ──> airlockd (control plane)
                                              │ internal tokens (JWT Ed25519)
                                              ▼
                                         airlock-worker (root on host/VM)
                                              │ userns + cgroup + seccomp + Landlock + netns
                                              ▼
                                         sandbox (__init + exec shims)
                                              │ veth (proxy mode only)
                                              ▼
                                         egress proxy (allowlist/SSRF/metering)
```

- **Control plane** is the policy/authority plane: tenants, API keys/scopes
  (`sandbox:rw`, `approval:write`, `audit:read`, `admin`), quotas, leases,
  approvals, audit, snapshot metadata, token signing (Ed25519). All tenant
  queries are tenant-scoped.
- **Worker** is a privileged host process. It must run in a dedicated VM or
  otherwise trusted host: worker root equals host root. Workers are only
  scheduled for the same trust domain; **native isolation is not strong
  multi-tenant isolation between hostile tenants on one worker**.
- **Sandbox** is untrusted code inside a user namespace (container root maps
  to a unique host uid range per sandbox), mount/pid/net/uts/ipc namespaces,
  cgroup v2, overlay rootfs, seccomp deny list + argument filters, Landlock
  write-only restrictions, cleared capabilities, `no_new_privs`, and optional
  egress proxy.
- **Egress proxy** is a host-side policy enforcement point for proxy-mode
  sandboxes: allowlist by exact/parent domain, IP validation rejecting
  metadata/private/loopback/link-local, DNS rebinding protection with pinned
  dial, per-sandbox byte/connection limits, audit events.
- **Guardrails (static AST/policy/LLM/approvals)** are a *risk signal and
  workflow layer*, not a security boundary. Mechanism layers (namespaces,
  cgroups, seccomp, Landlock, netns/nftables, egress proxy, file API) are the
  boundary.
- **MCP server** exposes eight sandbox tools only. It deliberately does **not**
  expose approval/decide tools; approvals require an operator key with
  `approval:write` via CLI/REST. MCP stdio keeps protocol stdout clean and logs
  to stderr.

## 3. Controls mapped to threats

| Threat | Control | Evidence |
|---|---|---|
| Host file/process access | rootfs only + pivot_root/chroot + pid/mount/userns + masked `/proc` + Landlock (ABI >= 3, fail-closed, includes REFER/TRUNCATE) + file API `RESOLVE_IN_ROOT`/no magic links/no symlinks on writes, writes confined to configured writable trees + init/shim non-dumpable (no `/proc/1/mem` hijack) + root overlay `nosuid,nodev` + snapshot tar validation and digest verification | redteam 05,06,11,12,20,27,46,47 |
| Privilege escalation | userns uid_map, no host root mapping, CapEff=0, ambient caps cleared, NoNewPrivs=1, seccomp blocks setuid/capset/mount/unshare/clone-ns | redteam 07,08,24 |
| Dangerous syscalls | seccomp deny list (`io_uring`, bpf, perf, keyctl, userfaultfd, ptrace, open_by_handle_at, …) + clone3 forced ENOSYS whenever the namespace arg filter is on + unknown syscall names rejected | redteam 05,07–10,13,14 |
| Resource exhaustion | cgroup v2 CPU/memory/pids + per-exec child cgroup OOM group kill, pids.max fork-bomb containment, loop/tmpfs hard disk quota, output truncation, timeouts | redteam 01–04,22; worker hardening/leak tests |
| Network egress | none mode has no default route; proxy mode uses per-worker nft table/veth names, allows only the proxy port toward the worker's own CIDR, drops direct public/private; proxy SSRF/DNS checks, hard shared day-scoped byte budget, TLS CONNECT SNI must equal the allowlisted CONNECT host (non-TLS CONNECT rejected unless explicitly enabled) | redteam 15–18; worker network tests; egress unit tests |
| Data exfiltration | egress allowlist, credential/exfil static hard-deny + policy, approval workflow, audit/metrics | redteam 17,19,25; guardrail eval |
| Prompt injection into agent | deterministic guardrails + approval + agent output filter (untrusted data wrapper, pattern neutralization) | redteam 25; agent tests; guardrail eval |
| Resource leaks / crash residue | GC/Reconcile/leases/fencing; `Destroy` removes cgroup/state/mount/veth/loop; worker restart GC | redteam 23,26; chaos worker kill; leak 500 |
| Unauthorized API use | API keys hashed, scopes (`sandbox:rw`, `policy:write`, `approval:write`, `audit:read`, `admin`), tenant isolation, short-lived Ed25519 sandbox/internal/worker tokens, per-worker enrollment secret for re-registration, epoch fencing, `/metrics` admin-only by default | control integration tests; E2E |

## 4. Residual risks and known limitations

1. **Shared kernel**: native sandbox is not a VM. Kernel 0-days, side-channel
   attacks, and microarchitectural leaks are out of scope. Use gVisor/
   Firecracker or separate VMs for hostile multi-tenant workloads.
2. **Same-worker trust domain**: UID ranges/cgroups/namespaces isolate
   processes but do not protect against a kernel-level cross-tenant attack or
   a hostile worker admin. Cross-trust-domain workloads must be split across
   workers/VMs.
3. **Worker root == host root**: a compromised worker process is host root.
   Deploy workers in a single-purpose VM, keep the API/CP separate, and treat
   the bootstrap/internal tokens as high-value secrets. Internal APIs are
   currently authenticated with CP-signed JWTs and loopback/private network
   assumptions; TLS/mTLS between CP and workers is a deployment requirement
   (terminate TLS in front of airlockd/worker or use private network/VM
   isolation). Never expose `/internal/*` to untrusted networks.
4. **Disk quota modes**: `loop` gives a hard ext4 image limit per sandbox;
   `tmpfs` gives a hard memory-backed limit (charged to the memory cgroup).
   A deployment without one of these modes has no hard disk quota and must not
   be used for untrusted code.
5. **Egress allowlisted exfiltration**: any allowed host can receive data.
   The proxy meters bytes and emits audit events (redteam 19) but does not
   inspect content. Keep allowlists minimal. Direct egress is blocked by
   netns/nftables in proxy mode; `none` mode has no default route. HTTPS
   CONNECT is bound to the requested host by requiring a matching TLS SNI
   (the proxy does not terminate TLS, so it cannot inspect the TLS payload);
   non-TLS CONNECT is denied unless a policy explicitly opts in. The daily
   byte cap is enforced atomically per sandbox on one worker proxy; the
   tenant-wide cap across multiple workers is reconciled through
   `usage_daily` events and can transiently overshoot by one event batch.
6. **Filesystem snapshots**: snapshot/fork restores the overlay upper layer
   only (filesystem-level consistency after freeze+syncfs); it does **not**
   save process memory, open sockets, or application transactions. Databases
   may need application-level quiescing. Snapshot extraction uses a shared
   snapshot UID mapped into each sandbox userns (container uid 65536) so forks
   with distinct host UID ranges can copy-up from the shared read-only lower
   layer; cache directories are worker-local (0700, root-only) and purged on
   delete/reconcile. Snapshot downloads are SHA-256 verified before install.
7. **Guardrails are not a boundary**: static rules/eval set are incomplete
   (4 known missed malicious samples in `guardrail-eval.md`; variable
   concatenation and interpreter-logic persistence evade static rules). The
   LLM reviewer is fail-closed and cached but is an untrusted signal and can
   be wrong or unavailable; `hard_deny` can never be lowered by the LLM.
   File content is not semantically reviewed; a compromised agent can issue
   commands that look benign. Use approvals (`approval:write` scope,
   `require_distinct_approver` for role separation) and review audit/decisions.
   Approval hashes bind the full referenced script content (up to the worker
   file limit) and are re-verified immediately before exec; scripts that
   cannot be bound/read are rejected rather than approved with a sentinel.
8. **Agent application layer**: the sandbox cannot stop an agent that is
   tricked into making a legal allowlisted request. The demo agent wraps tool
   outputs as untrusted data and removes common injection patterns, but this
   is defense-in-depth, not a guarantee; host applications must apply their
   own confirmation/filtering for sensitive actions and restrict API scopes.
9. **Auth/transport**: API keys are bearer tokens; TLS is enforced by airlockd
   refusing plaintext on non-loopback bind (including wildcard binds) unless
   cert/key are supplied. Scopes are `sandbox:rw`, `policy:write`,
   `approval:write`, `audit:read`, `admin`; tenant policy/guardrail/egress
   allowlist writes require `policy:write`, and global policies require
   `admin`. `/metrics` requires an admin key unless `--metrics-public` is set.
   Worker re-registration requires its per-worker enrollment secret (returned
   once; stored 0600 in `--enrollment-secret-file`, defaulting to a file
   under `--state-dir`) in addition to the bootstrap token. Use a persistent
   secret file/state dir, or the worker will need its DB row cleared after a
   reboot that wipes the secret. Key rotation/revocation is supported via DB
   but no SSO/OIDC in v0.1.
10. **Redteam scope**: the 47 automated tests cover DESIGN 6.8 concrete
    attempts plus hardening cases 28-47; they are self-tests, not a proof of
    security. Cases requiring kernel features skip loudly when unavailable.
11. **SSRF/DNS**: proxy validates all resolved A/AAAA and pins the dialed IP;
    rebinding tests cover records that change between/inside answers. A
    compromised DNS server or allowed host redirecting to internal resources
    through its own server remains out of scope (HTTP redirects are not
    followed by the proxy; clients could follow a 3xx to another host which
    goes back through the proxy and is re-checked).

## 5. Out of scope (v0.1)

- Kernel 0-days/exploits, CPU side channels, malicious host/worker admin;
- Strong multi-tenant isolation on one shared-kernel worker (use separate
  worker/VM or optional gVisor/Firecracker tiers);
- Memory/CRIU snapshots, GPU/macOS/Windows sandboxes, OCI image compatibility;
- Billing/HA multi-control-plane/multi-region;
- LLM as a security boundary; file-content semantic review;
- Full MITM protection of CP/worker internal HTTP inside a trusted network
  (use TLS termination/private network/VM isolation).

## 6. Verification pointers

- `go run ./tools/evalguard --evalset guardrail/evalset/ --out docs/guardrail-eval.md` — guardrail metrics with Wilson 95% CIs (malicious miss 4/150 = 2.7%, benign FPR 2/100 = 2.0%, prompt-injection-in-command category miss 0/20; the latter is a category coverage number, not a prompt-injection resistance claim, and the eval does not exercise the LLM reviewer).
- `go test ./redteam/... -tags=integration -v` — 47/47 passed in the documented
  privileged Linux test environment (`redteam/README.md`), including hardening
  cases 46-47.
- `./tools/chaos/run.sh` — worker/init/proxy kill, disk, DB disconnect, CP crash
  recovery, 500x leak test.
- `./benchmarks/run.sh --out benchmarks/results.json`, `./benchmarks/fork/run.sh`.
