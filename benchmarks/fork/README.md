# Snapshot fork benchmark (1 → N)

`./benchmarks/fork/run.sh [out.json]` runs `TestForkFiveLatencyAndParallelExec`
in a privileged Linux environment (Docker on macOS/Windows, direct root on
Linux with `AIRLOCK_TEST_STATE_BASE` on an ext4 mount). The test:

1. creates a base sandbox and writes `/workspace/seed.txt`;
2. freezes/syncfs/archives the upper layer (`tar --xattrs --acls` + zstd) and
   extracts it into the worker local layer cache (digest keyed);
3. creates N sandboxes in parallel with `lower = snapshot layer + template layers`
   and fresh per-sandbox loop/upper/work disks;
4. executes different parameters in all N forks concurrently, verifies each
   fork reads the seed file, writes its own `/workspace/out-<param>.txt`, and
   does not see another fork's output.

## Measured results

Recorded in [`results.json`](results.json) on this development machine
(OrbStack Linux aarch64 test container, loop ext4 disk mode, 128 MiB memory /
1000 mCPU per sandbox):

| Forks (N) | Layer install + N forks | Per fork (amortized) | Parallel exec of N jobs | Target |
|---:|---:|---:|---:|---|
| 1 | 25 ms | 25.4 ms | 106 ms | ≤ 500 ms |
| 5 | 63 ms | 12.7 ms | 108 ms | ≤ 500 ms |

The wall-clock `install_plus_fork` includes snapshot layer extraction into the
shared lower cache on the first fork; subsequent forks (and repeated forks) on
the same worker reuse the digest-keyed cache. Exec time includes a 100 ms sleep
in each job, confirming the jobs run concurrently (108 ms total for 5 forks).

## Semantics / caveats

- Snapshot is **filesystem-level only** (upper layer), not a CRIU/memory
  snapshot; forked sandboxes have no running processes.
- Forks share the read-only extracted lower layer and have independent upper
  layers (CoW). Whiteouts (deleted template files) and xattrs are preserved;
  extracted files are owned by the shared snapshot UID mapped into each
  sandbox user namespace (container uid 65536) so copy-up works across forks
  with different per-sandbox host UID ranges.
- Numbers are single-machine dev measurements, not a production guarantee.
