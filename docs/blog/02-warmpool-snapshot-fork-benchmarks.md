# Warm pools, snapshot/fork, and the numbers behind Airlock's latency

Agent loops make many short tool calls. Two latency questions dominate the
experience:

1. How fast can we get a ready sandbox? (cold create vs warm pool claim)
2. How fast can we fan out N variants of a prepared workspace? (snapshot + fork)

This post walks through Airlock's approach and the measured numbers. All data
comes from `benchmarks/results.json`, `benchmarks/fork/results.json`, and
`benchmarks/README.md`, which include environment metadata and the exact
scripts.

## Warm pool: claim in half a millisecond

Pre-forked containers are created with a temporary warm ID and wait for a
claim frame. A claim creates the real `sb-<id>` cgroup, moves `__init` into it,
removes the old warm cgroup, attaches network if needed, and sends the `go`
frame with per-sandbox env/workdir. On this development machine the 25-sample
warm claim P50 is **0.52 ms** (p95 0.76 ms, max 1.50 ms); the benchmark target
is under 20 ms. Cold create is ~28 ms median, dominated by `mkfs.ext4` on the
per-sandbox loop image. That difference is why the scheduler scores
`1000 * has_warm_ready + 100 * normalized_free_capacity - 5 * running`.

One bug caught during the macOS split-worker quickstart is worth noting:
`Manager.GC` protected sandboxes already in the manager map or warm-ready
slice, but a warm container still being prepared was not yet in either, so the
first reconcile GC could delete its state directory while `mkfs.ext4` was
running. Tracking in-flight creates (`creating` map) fixed the race. This is
exactly the kind of failure that appears only when the worker agent's GC runs
concurrently with pool warmup.

## Snapshots: freeze, syncfs, archive only upper

A snapshot needs a consistent filesystem view without stopping the sandbox
for long:

1. write `1` to the session cgroup's `cgroup.freeze` and wait until
   `cgroup.events` reports `frozen 1` (freezes the whole subtree);
2. `syncfs` on the upper filesystem;
3. archive only `upper/` with
   `tar --xattrs --xattrs-include=* --acls --numeric-owner | zstd`, computing
   sha256 as it streams into the content-addressed BlobStore;
4. unfreeze in a `defer` (all error paths included).

Whiteouts are preserved because `upper/` contains character-device 0/0
whiteout nodes when a template-lower file is deleted. To fork, the worker
extracts the tar+zstd layer into a local cache keyed by digest, preserving
whiteouts and xattrs, then mounts overlay with lower layers =
`[snapshot layer cache, template layers...]` and creates a fresh loop disk for
`disk/upper` and `disk/work`.

### The shared UID problem

Each sandbox's user namespace maps container root to a different host UID
range. A file extracted from snapshot A is owned by A's host UID, which is
unmapped in fork B; overlayfs copy-up then fails with `EOVERFLOW`. Copying the
extracted layer per fork would work but defeats sharing.

ADR 0003 describes the chosen fix: extract every inode into a shared worker
local layer cache (one per digest), chown everything to a worker-configured
shared snapshot UID, and map container uid/gid 65536 to that host UID in every
sandbox user namespace (in addition to the sandbox's exclusive 65536-id
range). On copy-up, files owned by the mapped snapshot UID are valid in the
fork's user namespace; new writes copy up into the fork's private upper disk.
The redteam suite checks the isolated uppers, whiteout preservation, and xattr
survival.

## Fork latency and benchmarks

Fork API request flow:

- validate snapshot `active`, reserve quota for `count` instances under a
  tenant advisory lock;
- select a single worker fitting all `count` instances;
- insert creating sandbox rows + leases + `snapshot_id` in one transaction;
  DB triggers increment `snapshots.refcount`;
- upload the layer to the worker cache if `HEAD` says it is missing;
- create all sandboxes in parallel (each with fresh upper/work loop disk);
- finalize all to `ready`, release reservation, return sandbox tokens.

Concurrent fork requests for the same snapshot are capped at two in flight
(`429 fork_in_progress`). Delete is a tombstone state machine
`active -> deleting -> deleted`: online workers are asked to purge the layer
digest, offline workers purge via reconcile `delete_layers`, blobs are removed
only when no other active/deleting snapshot references the digest.

Measured on OrbStack aarch64 (Linux 7.3.7-orbstack, 14 CPUs, loop ext4 mode):

| Metric | Result |
|---|---:|
| Snapshot layer install + 1 fork | 25 ms |
| Snapshot layer install + 5 forks | 58–63 ms total (~11.8–12.7 ms/fork) |
| 5 forks executing jobs in parallel | 108 ms (each job sleeps 150 ms in the demo script, confirming concurrency) |
| Exec `/bin/true` | ~2.6 ms |
| Exec `python3 -c 'print(1)'` | ~7.1 ms |
| File write/read 1 MiB | 0.41 ms / 0.17 ms |
| Destroy | ~20 ms |
| 50 sandboxes created concurrently | 463 ms total; p50 221 ms, p95 434 ms; all `/bin/true` exec 32 ms; destroy all 58 ms |
| 500 create/exec/destroy loop (proxy mode) | 16.03 s; zero leftover cgroups/dirs/mounts/veth/nft/loop, goroutines/heap baseline |

The 50-sandbox and 500-iteration runs also validate cleanup: after each loop,
the test calls `Manager.GC` and polls until cgroups, state dirs, mountinfo,
veth links and the nftables table are gone. The leak test checks goroutine and
heap baselines after `runtime.GC`.

## Reproduce

```bash
./benchmarks/run.sh --out benchmarks/results.json
python3 benchmarks/chart.py benchmarks/results.json benchmarks/chart.svg
./benchmarks/fork/run.sh benchmarks/fork/results.json
./tools/chaos/run.sh
```

These are single-machine dev measurements, not production guarantees. The
repository deliberately avoids claiming speedups that were not measured; x86_64
Ubuntu 24.04 VM numbers can be regenerated with the same scripts.
