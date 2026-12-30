# Building a Linux sandbox engine from scratch in Go (namespaces, seccomp, Landlock)

Airlock exists because running LLM-generated code requires a sandbox that is
fast enough for an interactive agent loop (every tool call may be an exec) and
simple enough to reason about. We did not want to shell out to Docker inside
the hot path, so the v0.1 native engine implements the mechanism layer itself
in Go: user namespaces, overlayfs, pivot_root/chroot, cgroup v2, seccomp BPF,
Landlock, per-sandbox loop ext4 disks, and network namespaces with nftables.

This post describes the non-obvious parts and links to the code that proves
them in CI.

## Process and filesystem model

`airlock-sandbox` is a multi-call binary:

- `__init` is PID 1 inside a fresh PID namespace. It mounts private mount
  state, brings up `lo`, mounts overlay using lower layers from an immutable
  template rootfs and a per-sandbox writable `upper/`, pivots into the merged
  root, masks sensitive `/proc` files, starts a `SOCK_SEQPACKET` control
  socket, and serves exec/file/snapshot requests until shutdown.
- `__exec` is a one-shot shim forked per exec. It applies `no_new_privs`,
  Landlock (write-class rights only), seccomp, rlimits, identity and then
  `execve`s the target.

Communication uses length-prefixed frames with `SCM_RIGHTS` fd passing (stdio
pipes or a PTY slave). Keeping one socketpair per sandbox avoids a daemon per
sandbox and gives the worker backpressure-free streaming.

A subtle Linux detail: overlayfs mounted inside a user namespace works best
with the `userxattr` option. The worker maps container root to a unique host
UID range (65536 ids per sandbox slot) so sandboxes cannot signal or ptrace
each other through host IDs. For the host pre-mount fallback
(`--overlay-mode worker`), the worker mounts overlay as host root and `__init`
`chroot`s instead of `pivot_root` because `pivot_root` rejects locked mounts.

## seccomp: a tiny pure-Go BPF compiler

There are Go libraries for seccomp, but we wanted the profile to be readable
YAML with deterministic generated BPF and unit tests that inspect the
compiled instructions. The profile in `templates/python/seccomp/profile.yaml`
is deny-list based for v0.1:

- syscalls like `mount`, `unshare`, `ptrace`, `io_uring_setup`, `bpf`,
  `perf_event_open`, `keyctl`, `open_by_handle_at` return `EPERM`;
- `clone3` returns `ENOSYS` so libc/Go fall back to `clone`, whose flags the
  argument filter checks for namespace bits;
- `ioctl` checks `TIOCSTI`; `socket` filters domains/types (allow UNIX/INET
  stream/dgram, reject `AF_PACKET`/`AF_NETLINK` and `SOCK_RAW`).

Why `clone3 -> ENOSYS`? Modern glibc tries `clone3` first, and seccomp cannot
inspect pointer arguments (the flags live behind a userspace pointer). By
returning `ENOSYS` we force a fallback to `clone`, where the namespace flags
are directly visible in a register and can be rejected. Redteam tests 07/08
verify both paths.

## Landlock: write-only restrictions

A deny-list seccomp profile is a policy choice, not a proof: unknown syscalls
pass. Landlock adds a second, unprivileged kernel LSM layer restricting
write-class operations to `/workspace`, `/tmp`, `/dev/shm` plus
`/dev/null`, `/dev/zero`, `/dev/tty`. Reads stay open (`/proc/self/status`,
`/dev/urandom`, CPU info). The redteam test writes to `/usr/bin`,
`/etc`, `/var/tmp` (denied) and `/dev/null` (allowed), and the basic sandbox
test checks write through an in-root `/etc` symlink stays inside the overlay
copy-up instead of touching host `/etc`.

## Resource limits that actually recover

- **pids.max**: fork bombs hit `EAGAIN`; the Python probe loops until fork
  fails and prints `fork_err 11`, then the session still executes commands.
- **Memory**: each exec gets a child cgroup with `memory.max` strictly below
  the session limit and `memory.oom.group=1`, so a memory bomb is attributed
  to that exec (`reason=oom`, `SIGKILL`) while the session survives. A second
  test intentionally pressures the parent limit to verify parent attribution.
- **Disk**: each sandbox gets a fixed-size loop ext4 image (`disk.img`) mounted
  at `disk/`, with `upper/` and `work/` inside it. Writing 48 MiB into a 32
  MiB sandbox yields `ENOSPC` and the backing image remains exactly 32 MiB.
  A tmpfs upper mode is available for environments without loop devices.
- **Time**: worker-side timeout kills the whole exec child cgroup with
  `cgroup.kill`, including processes that called `setsid` and redirected
  stdio.

## File API hardening

The worker file API never opens host paths directly. Requests go to `__init`
with normalized relative paths; `openat2` uses `RESOLVE_IN_ROOT |
RESOLVE_NO_MAGICLINKS` (and `RESOLVE_NO_SYMLINKS` when configured). Traversal
segments are rejected during normalization, absolute paths are pinned inside
the sandbox root, `/proc/self/root/...` magic links fail, and writing through a
symlink to `/etc` creates a file inside the sandbox overlay rather than the
host. The worker path is also reachable from the CP file proxy only with a
short-lived sandbox token.

## Proving it

The redteam suite (`redteam/README.md`) has 45 tests: the original 27 are
mapped to DESIGN 6.8 and 18 extended cases probe seccomp/socket matrices,
Landlock operations, /proc and device policies, rlimits, uid_map writes,
host env/fd/signal isolation, file API /tmp isolation, snapshot extraction,
warm-pool reuse, IPC/UTS namespaces, egress IP-range/CONNECT/UDP/IPv6 checks
and guardrail bypasses. In the documented container environment 45/45 pass;
tests skip with an explicit reason when a kernel capability is missing.

None of this makes a shared kernel a VM boundary. The native tier is for
semi-trusted LLM code; hostile multi-tenant workloads should run one trust
domain per worker/VM or use a stronger runtime tier. The threat model and
snapshot/fork design are in `docs/threat-model.md` and ADRs 0001–0004.
