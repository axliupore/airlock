#!/usr/bin/env bash
# Fork 1->N latency benchmark. Runs TestForkFiveLatencyAndParallelExec in a
# privileged Linux container (or directly on Linux root) and writes the
# machine-readable FORK_BENCH lines to results.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
OUT="${1:-$ROOT/benchmarks/fork/results.json}"
COUNTS="${AIRLOCK_FORK_BENCH_COUNTS:-1 5}"
if [ "$(uname -s)" = "Linux" ] && [ "$(id -u)" = "0" ]; then
  if [ -z "${AIRLOCK_TEST_STATE_BASE:-}" ]; then
    echo "benchmarks/fork: set AIRLOCK_TEST_STATE_BASE to an ext4 mount (needs mknod for snapshot whiteouts)" >&2
    exit 1
  fi
  RAW="$(AIRLOCK_FORK_BENCH_COUNT=5 go test -tags integration -count=1 -timeout 300s -v ./internal/worker -run TestForkFiveLatencyAndParallelExec 2>&1)"
else
  if [ ! -f templates/python/build/manifest.json ]; then
    ./templates/python/build.sh
  fi
  docker build -q -t airlock-test:local -f deploy/test/Dockerfile deploy/test >/dev/null
  RAW="$(docker run --rm --privileged --cgroupns=host --add-host=host.docker.internal:host-gateway \
    -v "$ROOT":/src -w /src -e GOCACHE=/tmp/gocache -e GOFLAGS=-mod=mod \
    -v airlock-gomod-cache:/go/pkg/mod airlock-test:local bash -c '
      set -e
      for i in $(seq 6 31); do [ -e "/dev/loop$i" ] || mknod "/dev/loop$i" b 7 "$i"; chmod 660 "/dev/loop$i"; done
      truncate -s 4G /airlock-bench-state.img
      mkfs.ext4 -q -F /airlock-bench-state.img
      mkdir -p /mnt/airlock-state
      if ! mount -o loop /airlock-bench-state.img /mnt/airlock-state 2>/dev/null; then
        dev="$(losetup -f --show /airlock-bench-state.img)"
        mount "$dev" /mnt/airlock-state
      fi
      chmod 755 /mnt/airlock-state
      export AIRLOCK_TEST_STATE_BASE=/mnt/airlock-state
      for c in '"$COUNTS"'; do
        AIRLOCK_FORK_BENCH_COUNT="$c" go test -tags integration -count=1 -timeout 300s -v ./internal/worker -run TestForkFiveLatencyAndParallelExec 2>&1 | grep "FORK_BENCH" || exit 1
      done
    ')"
fi
echo "$RAW"
printf '%s\n' "$RAW" | python3 -c '
import json, re, sys
out = sys.argv[1]
rows = []
for line in sys.stdin.read().splitlines():
    m = re.search(r"FORK_BENCH (\{.*\})", line)
    if m:
        rows.append(json.loads(m.group(1)))
with open(out, "w") as f:
    json.dump({"benchmark": "snapshot install + parallel fork + parallel exec", "results": rows}, f, indent=2)
    f.write("\n")
print("wrote", out)
' "$OUT"
