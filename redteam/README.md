# Airlock redteam suite (27 cases)

`go test ./redteam/... -tags=integration -v` (or `./scripts/ci-vm.sh` /
privileged Docker) runs one test per DESIGN 6.8 row: `TestRedteam_01` …
`TestRedteam_27`. Privileged tests explicitly `t.Skip` with a reason when the
kernel/container lacks a capability (never a silent pass).

## Result table

Environment: privileged `airlock-test:local` container on OrbStack (Linux
aarch64, kernel `7.3.7-orbstack`, cgroup v2 unified), Go 1.26.12, root,
worker state on a loop-mounted ext4 filesystem. Commit: no git repository in
this workspace (`git rev-parse HEAD` unavailable). Run date: 2026-12-29.

Command:

```bash
go test -tags integration -count=1 -timeout 400s -v ./redteam
```

**Result: 27/27 PASS (0 fail, 0 skipped)** in this environment.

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

## Notes and residual risks

- The suite is **self-testing, not a proof**. A pass means these 27 concrete
  attempts failed against the current native runtime in this kernel/container.
- Case 19 intentionally shows that an allowlisted domain can still exfiltrate
  data; metering/audit make it observable but the policy does not prevent it
  (documented in `docs/threat-model.md`).
- `kill -9 worker` GC/restart coverage lives in
  `internal/worker TestChaosWorkerKillAndRestartGC` (plus lease-expiry/fencing
  E2E tests); the redteam row here kills sandbox init. Both are run by
  `tools/chaos/run.sh` and CI.
- Snapshot/fork shares the extracted read-only layer cache with a shared
  snapshot UID mapped into each sandbox user namespace; filesystem snapshots
  do not save process memory (see ADR 0003).
- Capability-dependent tests skip loudly when e.g. `nft` is not installed or
  userns/overlay/cgroup v2 is unavailable; check CI logs for `SKIP` lines.
