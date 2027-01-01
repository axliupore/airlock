# Chaos / fault-injection suite

`./tools/chaos/run.sh` runs privileged fault-injection tests (Docker on
macOS/Windows, direct root on Linux with `AIRLOCK_TEST_STATE_BASE` on ext4).

| Fault | Automated coverage | Expected convergence |
|---|---|---|
| `kill -9` worker process | `TestChaosWorkerKillAndRestartGC` (`internal/worker`) | Restart manager GC removes stale sandbox dirs, `sb-*` cgroups, host per-worker `al<tag>-*` veths, loop backing files and orphan init processes; quota slots reusable |
| `kill -9` sandbox init | `TestRedteam_23_KillInitCleansUp` | PID namespace teardown kills descendants; `Destroy` removes cgroup/state/mounts; new sandbox works |
| `kill -9` / stop egress proxy | `TestChaosProxyStopAndRestart` | Sandbox egress fails while local exec stays healthy; restarting proxy restores egress without restarting sandbox |
| Disk full / hard limit | `TestRedteam_03_DiskHardLimit` | loop ext4 size fixed; writes hit `ENOSPC`; host disk bounded |
| CP crash mid-create/fork | `TestSnapshotForkCrashRecovery`, `TestReconcileCrashRecoveryCreatingTimeoutAndTTL` | `creating` times out to `failed`, snapshot refcount decremented, `quota_reservations` and pending `idempotency_keys` reaped/expired |
| DB brief disconnect | `TestChaosDBDisconnectRecovery` | pgx pool reconnects; API/Reap recover without leaking leases or quotas |
| Lease expiry / fencing | `TestControlPlaneWorkerWebSocketExecEndToEnd`, `TestWorkerOfflineLeaseExpiryAndFencing` | Old worker heartbeat renews 0 leases and destroys local sandbox; quota released |
| 500x create/destroy leak | `TestLeak500CreateDestroy` (`internal/worker`) | cgroups, state dirs, mounts, veths, nftables table, loop backing files, goroutines, heap return to baseline |

All privileged tests skip with an explicit reason when the kernel/container
lacks a capability; the script never reports a skipped assertion as passed.
