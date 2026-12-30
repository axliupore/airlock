# Airlock benchmarks

- Full v0.1 matrix generator: `./benchmarks/run.sh --out benchmarks/results.json`
  (supports `--baseline` for the smaller step-04 subset `results-v0.json`).
- Raw JSON: [`results.json`](results.json) · chart: [`chart.svg`](chart.svg)
  (render with `python3 benchmarks/chart.py benchmarks/results.json benchmarks/chart.svg`).
- Snapshot fork 1→N: [`fork/README.md`](fork/README.md), [`fork/results.json`](fork/results.json).

## Environment (this run)

- Date: 2026-12-29
- Runner: `airlock-test:local` privileged Linux container on OrbStack
  (`docker run --privileged --cgroupns=host`, 14 CPU exposed), aarch64
- Kernel: `Linux 7.3.7-orbstack` (cgroup v2 unified)
- Go: `go version go1.26.12 linux/arm64`
- Template: `templates/python` built offline (`templates/python/build.sh`)
- Disk mode: `loop` (per-sandbox fixed-size ext4 image; cold create includes
  truncate + `mkfs.ext4` + loop mount + overlay + init start)
- Default resources for single-sandbox benchmarks: CPU 1000m, memory 128MiB,
  PIDs 64, disk 64MiB; `-benchtime=10x -count=3`; warm latency 25 samples;
  50-sandbox concurrent steady state uses 200mCPU / 32MiB mem / 32MiB disk.

## Results

| Metric | Measured | Target / notes |
|---|---:|---|
| Cold create `BenchmarkColdCreate` | 22.4 / 28.4 / 29.0 ms (median **28.4 ms**) | loop `mkfs.ext4` dominates |
| Warm pool claim `BenchmarkWarmClaim` | 0.60 / 0.58 / 0.60 ms; 25-sample P50 **0.516 ms** (p95 0.757, max 1.495) | < 20 ms |
| Exec `/bin/true` | 2.69 / 2.59 / 2.14 ms (median **2.59 ms**) | includes exec cgroup + shim + pumps |
| Exec PTY `/bin/true` | median **2.05 ms** | PTY pair + resize path |
| Exec `python3 -c 'print(1)'` | 7.17 / 7.14 / 7.04 ms (median **7.14 ms**) | Python interpreter startup |
| File write 1 MiB | median **0.409 ms** | file API via init + memfd |
| File read 1 MiB | median **0.168 ms** | file API |
| Destroy latency | median **20.1 ms** | unmount disk, cgroup rmdir, teardown |
| Idle `__init` memory | median **0.11 MiB** (3 samples; reported `idle_mb`) | low warm pool cost |
| Snapshot install + fork 1 fork | **25 ms** total (25.4 ms/fork) | ≤ 500 ms |
| Snapshot install + fork 5 forks | **58–63 ms** total (~11.8–12.7 ms/fork), parallel exec of 5 jobs **108 ms** | ≤ 500 ms; shared read-only lower, independent uppers |
| 50 sandboxes concurrently created | total **463 ms**; p50 **220.9 ms**, p95 **434.3 ms** | 50 concurrent `/bin/true` exec **32 ms**, destroy all **58 ms** |
| 500× create/exec/destroy leak test (proxy mode) | 500 iterations in **16.03 s** (~32.1 ms avg), 0 residual cgroup/dir/mount/veth/nft/loop, goroutines/heap baseline | leak residue = 0 |

## Notes

- The cold-create cost is dominated by per-sandbox loop image `mkfs.ext4`
  (~20–25 ms); warm claim skips that. Future optimization: preformatted image
  pool or project quota.
- Fork numbers include the first-fork local layer cache extraction; subsequent
  forks on the same worker reuse the digest-keyed cache.
- These are single-machine development-container measurements, not a
  production guarantee. x86_64 Ubuntu 24.04 VM numbers should be re-run with
  `./benchmarks/run.sh` on target hardware; no unmeasured speedup claims are
  made.
- `results-v0.json` is the earlier step-04 baseline subset (`--baseline`).

## Legacy v0 subset

`benchmarks/run.sh --baseline --out benchmarks/results-v0.json` runs only
`BenchmarkColdCreate|BenchmarkWarmClaim|BenchmarkExecTrue|BenchmarkExecPythonPrint|BenchmarkIdleMemory`
plus the 25-sample warm claim latency distribution.
