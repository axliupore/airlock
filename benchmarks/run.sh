#!/usr/bin/env bash
# Benchmark v0 baseline runner.
#
# Usage:
#   ./benchmarks/run.sh --baseline --out benchmarks/results-v0.json
#
# On Linux as root it runs `go test -bench` directly (needs cgroup v2, mount,
# loop). On macOS/Windows it uses the privileged airlock-test container.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASELINE=0
OUT="benchmarks/results-v0.json"
BENCHTIME="${AIRLOCK_BENCHTIME:-10x}"
COUNT="${AIRLOCK_BENCH_COUNT:-3}"

while [ $# -gt 0 ]; do
  case "$1" in
    --baseline) BASELINE=1; shift ;;
    --out) OUT="$2"; shift 2 ;;
    --benchtime) BENCHTIME="$2"; shift 2 ;;
    --count) COUNT="$2"; shift 2 ;;
    -h|--help)
      echo "usage: $0 --baseline --out <file> [--benchtime 10x] [--count 3]"
      exit 0 ;;
    *) echo "run.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done

if [ ! -f templates/python/build/manifest.json ]; then
  echo "==> building python template (missing templates/python/build)"
  ./templates/python/build.sh
fi

MODE="local"
if [ "$(uname -s)" != "Linux" ] || [ "$(id -u)" != "0" ]; then
  MODE="docker"
fi

LOOP_PRELUDE='for i in $(seq 6 63); do [ -e "/dev/loop$i" ] || mknod "/dev/loop$i" b 7 "$i"; chmod 660 "/dev/loop$i"; done; '

run_in_env() {
  if [ "$MODE" = "local" ]; then
    bash -c "$1"
  else
    docker run --rm --privileged --cgroupns=host --add-host=host.docker.internal:host-gateway \
      -v "$ROOT":/src -v airlock-gomod-cache:/go/pkg/mod -w /src \
      -e GOCACHE=/tmp/gocache -e GOFLAGS=-mod=mod \
      airlock-test:local bash -c "$LOOP_PRELUDE $1"
  fi
}

FORK_PRELUDE='truncate -s 4G /airlock-bench-state.img; mkfs.ext4 -q -F /airlock-bench-state.img; mkdir -p /mnt/airlock-state; if ! mount -o loop /airlock-bench-state.img /mnt/airlock-state 2>/dev/null; then dev="$(losetup -f --show /airlock-bench-state.img)"; mount "$dev" /mnt/airlock-state; fi; chmod 755 /mnt/airlock-state; export AIRLOCK_TEST_STATE_BASE=/mnt/airlock-state; '

if [ "$MODE" = "docker" ]; then
  docker build -t airlock-test:local -f deploy/test/Dockerfile deploy/test >/dev/null
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/airlock-bench.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

echo "==> collecting environment metadata ($MODE)"
META_ARGS=()
while IFS='=' read -r k v; do
  [ -n "$k" ] && META_ARGS+=(--meta "$k=$v")
done < <(run_in_env 'printf "kernel=%s\n" "$(uname -sr)"; printf "arch=%s\n" "$(uname -m)"; printf "go=%s\n" "$(go version)"; printf "cpus=%s\n" "$(nproc)"; printf "mode=%s\n" "'"$MODE"'"')

BENCH_RE='Benchmark(ColdCreate|WarmClaim|ExecTrue|ExecPythonPrint|IdleMemory)$'
if [ "$BASELINE" -eq 0 ]; then
  BENCH_RE='Benchmark.*'
fi

echo "==> running benchmarks (benchtime=$BENCHTIME count=$COUNT)"
run_in_env "GOFLAGS=-mod=mod go test -tags integration -json -run '^\$' -bench '$BENCH_RE' -benchmem -benchtime=$BENCHTIME -count=$COUNT -timeout 300s ./internal/worker" > "$TMP/bench.ndjson" 2> "$TMP/bench.err" || {
  echo "run.sh: benchmark run failed" >&2
  cat "$TMP/bench.err" >&2
  exit 1
}

echo "==> measuring warm claim latency distribution (25 samples)"
run_in_env "GOFLAGS=-mod=mod go test -tags integration -json -v -run '^TestWarmClaimLatencyStats$' -count=1 -timeout 120s ./internal/worker" > "$TMP/stats.ndjson" 2> "$TMP/stats.err" || {
  echo "run.sh: warm latency measurement failed" >&2
  cat "$TMP/stats.err" >&2
  exit 1
}

INPUTS=("$TMP/bench.ndjson" "$TMP/stats.ndjson")
if [ "$BASELINE" -eq 0 ]; then
  echo "==> measuring PTY/file/destroy/50-sandbox matrix"
  run_in_env "GOFLAGS=-mod=mod go test -tags integration -json -v -run '^TestBenchMatrixExtras\$' -count=1 -timeout 240s ./internal/worker" > "$TMP/extras.ndjson" 2> "$TMP/extras.err" || {
    echo "run.sh: matrix extras measurement failed" >&2
    cat "$TMP/extras.err" >&2
    exit 1
  }
  INPUTS+=("$TMP/extras.ndjson")
  echo "==> measuring snapshot fork 1->5"
  run_in_env "${FORK_PRELUDE} GOFLAGS=-mod=mod go test -tags integration -json -v -run '^TestForkFiveLatencyAndParallelExec\$' -count=1 -timeout 180s ./internal/worker" > "$TMP/fork.ndjson" 2> "$TMP/fork.err" || {
    echo "run.sh: fork benchmark failed" >&2
    cat "$TMP/fork.err" >&2
    exit 1
  }
  INPUTS+=("$TMP/fork.ndjson")
  echo "==> measuring 500 create/destroy leak loop"
  run_in_env "GOFLAGS=-mod=mod go test -tags integration -json -v -run '^TestLeak500CreateDestroy\$' -count=1 -timeout 300s ./internal/worker" > "$TMP/leak.ndjson" 2> "$TMP/leak.err" || {
    echo "run.sh: leak test failed" >&2
    cat "$TMP/leak.err" >&2
    exit 1
  }
  INPUTS+=("$TMP/leak.ndjson")
fi

echo "==> parsing results"
go run ./benchmarks/cmd/parsebench --out "$OUT" "${META_ARGS[@]}" "${INPUTS[@]}"
echo "==> wrote $OUT"
