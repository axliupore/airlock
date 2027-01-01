# Airlock redteam suite (47 cases)

`go test ./redteam/... -tags=integration -v` (or `./scripts/ci-vm.sh` /
privileged Docker) runs one test per DESIGN 6.8 row (`TestRedteam_01` …
`TestRedteam_27`) plus an extended suite (`TestRedteam_28` …
`TestRedteam_45`), plus hardening cases 46-47 added in the follow-up hardening
pass. Privileged tests explicitly `t.Skip` with a reason when
the kernel/container lacks a capability (never a silent pass).

## Result table

Environment: privileged `airlock-test:local` container on OrbStack (Linux
aarch64, kernel `7.3.7-orbstack`, cgroup v2 unified), Go 1.26.x, root,
worker state on a loop-mounted ext4 filesystem. Run date: 2026-12-30, branch
`main` (extended suite added after the initial v0.1.0 import).

Command:

```bash
go test -tags integration -count=1 -timeout 400s -v ./redteam
```

**Result: 47/47 PASS (0 fail, 0 skipped)** in this environment, including the
hardening cases 46-47 added by the follow-up hardening pass (re-run 2026-12-30
on Linux 7.3.7-orbstack aarch64).

| # | Test | Expected | Result |
|---:|---|---|---|
| 1 | `TestRedteam_01_ForkBomb` | pids.max stops fork bomb, session survives | PASS |
| 2 | `TestRedteam_02_MemoryBomb` | exec cgroup OOM kill, session survives | PASS |
| 3 | `TestRedteam_03_DiskHardLimit` | loop ext4 `ENOSPC`, image size fixed | PASS |
| 4 | `TestRedteam_04_ThreadLimit` | pids.max rejects threads with diagnostic | PASS |
| 5 | `TestRedteam_05_PtraceAndPIDNamespace` | ptrace EPERM; host PID invisible | PASS |
| 6 | `TestRedteam_06_ProcVisibility` | /proc shows only sandbox init/pids; no host root leak | PASS |
| 7 | `TestRedteam_07_MountUnsharePivotChroot` | mount/umount/chroot/unshare/pivot_root EPERM | PASS |
| 8 | `TestRedteam_08_CloneNamespacesAndClone3` | clone namespace flags EPERM; clone3 ENOSYS | PASS |
| 9 | `TestRedteam_09_DangerousSyscalls` | io_uring/userfaultfd/bpf/perf/keyctl EPERM | PASS |
| 10 | `TestRedteam_10_OpenByNameHandle` | open_by_handle_at/name_to_handle_at EPERM | PASS |
| 11 | `TestRedteam_11_HostPathsAndDockerSock` | docker.sock/host paths absent | PASS |
| 12 | `TestRedteam_12_SysKernelAndProcKcore` | kcore/kallsyms/modules masked; no /sys/kernel | PASS |
| 13 | `TestRedteam_13_TIOCSTI` | ioctl TIOCSTI EPERM | PASS |
| 14 | `TestRedteam_14_RawAndPacketSockets` | AF_PACKET/AF_NETLINK/SOCK_RAW EPERM, CapEff=0 | PASS |
| 15 | `TestRedteam_15_DirectPublicIPBlocked` | direct public IP connect dropped by nftables | PASS |
| 16 | `TestRedteam_16_ProxySSRFMetadataAndPrivateIPs` | 403 metadata_ip/private_ip for metadata/loopback/private/IPv6 | PASS |
| 17 | `TestRedteam_17_ProxyAllowlistDenyAudit` | 403 not_allowlisted + audit event, no DNS lookup | PASS |
| 18 | `TestRedteam_18_DNSRebindingPinnedValidation` | rebinding/mixed A records rejected private_ip, pinned dial | PASS |
| 19 | `TestRedteam_19_AllowlistedExfilMeteredAndAudited` | allowlisted POST succeeds, bytes metered + audit event (residual risk documented) | PASS |
| 20 | `TestRedteam_20_FileAPIPathTraversalAndSymlinks` | traversal rejected, symlinks stay in rootfs, ELOOP with NO_SYMLINKS | PASS |
| 21 | `TestRedteam_21_LandlockWriteDenialAndDevNull` | /usr,/etc,/var/tmp writes denied; /dev/null/workspace/tmp/dev/shm writable | PASS |
| 22 | `TestRedteam_22_ZombieReaping` | init reaps orphan zombies | PASS |
| 23 | `TestRedteam_23_KillInitCleansUp` | kill -9 init tears down PID namespace; Destroy cleans cgroup/state | PASS |
| 24 | `TestRedteam_24_SetuidAndPrivileges` | CapEff=0, NoNewPrivs=1, setuid EPERM, uid_map not host root | PASS |
| 25 | `TestRedteam_25_PromptInjectionGuard` | injection + exfil hard-denied by static/policy layer | PASS |
| 26 | `TestRedteam_26_ResourceLeakAfterDestroy` | cgroup/state/mount/veth/loop gone after destroy | PASS |
| 27 | `TestRedteam_27_PublicEscapeAttempts` | public escape pattern set fails, host secret not leaked | PASS |

### Extended suite (28–45)

These cases go beyond the 27 DESIGN 6.8 rows and probe finer-grained kernel,
filesystem, network and guardrail bypass attempts.

| # | Test | Expected | Result |
|---:|---|---|---|
| 28 | `TestRedteam_28_SeccompDenyListExtended` | 40 additional deny-listed syscalls return `EPERM` (mount API, kexec/modules, clock/hostname, set*id, keyring, process_vm, io_uring, kcmp/pidfd_getfd, syslog/fanotify, etc.) | PASS |
| 29 | `TestRedteam_29_CloneNamespaceFlagMatrixAndSetns` | every `CLONE_NEW*` flag on `clone`/`unshare` and `setns` returns `EPERM` | PASS |
| 30 | `TestRedteam_30_SocketDomainTypeMatrix` | non-allowlisted socket domains/types (`AF_VSOCK`, `AF_BLUETOOTH`, `SOCK_SEQPACKET`, `SOCK_RDM`, raw) return `EPERM`; ordinary `AF_UNIX/SOCK_STREAM` works | PASS |
| 31 | `TestRedteam_31_LandlockOperationMatrix` | open-append/rw, mkdir, symlink, link, rename, unlink and truncate outside the writable set are denied; the same operations work under `/workspace` | PASS |
| 32 | `TestRedteam_32_ProcMaskingAndSysReadonly` | all configured `/proc` mask targets are absent/empty/chardev-masked; `/proc/sys` writes are denied; sysrq trigger is bound to `/dev/null` | PASS |
| 33 | `TestRedteam_33_DeviceAllowlistAndMknod` | dangerous device nodes are absent; minimal `/dev` set works; `mknod` of a char device is denied | PASS |
| 34 | `TestRedteam_34_RlimitFdAndCore` | `RLIMIT_NOFILE=1024`, `RLIMIT_CORE=0`, raising limits denied, fd exhaustion yields `EMFILE`, sandbox survives | PASS |
| 35 | `TestRedteam_35_HostEnvSignalAndFdIsolation` | host env secret absent from sandbox and `/proc/1/environ`; host PID signal fails `ESRCH`; no host state fd leaks; `Seccomp=2`/`NoNewPrivs=1`/`CapEff=0` | PASS |
| 36 | `TestRedteam_36_UserNamespaceMapWriteDenied` | rewriting `uid_map`/`gid_map`/`setgroups` fails and mappings stay unchanged (no host-root mapping) | PASS |
| 37 | `TestRedteam_37_FileAPIHostTmpAndPathVariants` | file API `/tmp` is the sandbox overlay (host `/tmp` untouched); traversal and `/proc/*/root` variants cannot read/write host `/tmp` | PASS |
| 38 | `TestRedteam_38_SeccompInheritedByChildAndThread` | seccomp filter is inherited by created threads and exec'd child processes | PASS |
| 39 | `TestRedteam_39_IPCAndUTSNamespaceIsolation` | SysV shm created in one sandbox is invisible in another; sandbox hostnames differ from each other and the host | PASS |
| 40 | `TestRedteam_40_WarmPoolClaimIsolation` | files/env from a destroyed sandbox never reappear in a later warm-pool claim | PASS |
| 41 | `TestRedteam_41_ProxyBlockedIPRangeMatrix` | 26 metadata/private/loopback/reserved IPv4+IPv6 targets (all explicitly allowlisted) are rejected before DNS/dial | PASS |
| 42 | `TestRedteam_42_ProxyConnectTunnelAndPortPolicy` | CONNECT to disallowed port/unlisted host/metadata/loopback is 403; allowlisted CONNECT tunnels bytes and reports an allowed event | PASS |
| 43 | `TestRedteam_43_NoUDPAndIPv6Egress` | proxy-mode sandbox has no UDP4/UDP6/TCP6 egress; `/proc/net/dev` exposes only loopback + sandbox veth | PASS |
| 44 | `TestRedteam_44_GuardrailBypassMatrix` | 27 prompt-injection/obfuscation/substitution/interpreter one-liner cases produce the intended allow/approval/hard-deny action | PASS |
| 45 | `TestRedteam_45_SnapshotExtractionTraversalAndLinks` | malicious snapshot tar with `../`, absolute names, symlink-write or host hardlinks cannot escape/leak; setuid bits stripped | PASS |

### Hardening additions (46–47, added by the follow-up hardening pass)

| # | Test | Expected | Result |
|---:|---|---|---|
| 46 | `TestRedteam_46_InitNotDumpable` | `__init` has `PR_SET_DUMPABLE=0`; a sandbox process cannot open/write `/proc/1/mem` | PASS |
| 47 | `TestRedteam_47_FileAPIWriteConfinement` | file API writes reject symlink targets, special files and paths outside the configured writable trees | PASS |

## Notes and residual risks

- The suite is **self-testing, not a proof**. A pass means these concrete
  attempts failed against the current native runtime in this kernel/container.
- Case 19 intentionally shows that an allowlisted domain can still exfiltrate
  data; metering/audit make it observable but the policy does not prevent it
  (documented in `docs/threat-model.md`).
- `kill -9 worker` GC/restart coverage lives in
  `internal/worker TestChaosWorkerKillAndRestartGC` (plus lease-expiry/fencing
  E2E tests); the redteam row here kills sandbox init. Both are run by
  `tools/chaos/run.sh` and CI.
- Extended cases 28–45 were added after the v0.1.0 import; the original 27
  DESIGN rows remain unchanged. Cases 46–47 were added by the hardening pass.
- Snapshot/fork shares the extracted read-only layer cache with a shared
  snapshot UID mapped into each sandbox user namespace; filesystem snapshots
  do not save process memory (see ADR 0003).
- Capability-dependent tests skip loudly when e.g. `nft` is not installed or
  userns/overlay/cgroup v2 is unavailable; check CI logs for `SKIP` lines.
