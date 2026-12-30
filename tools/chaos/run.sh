#!/usr/bin/env bash
# Fault-injection / chaos suite: kill -9 worker/init, proxy stop/restart,
# disk full/read-only probes, CP crash recovery (creating/fork/quota
# reservations/idempotency), 500-iteration leak test, and DB reconnect.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

run_tests() {
  local label="$1"; shift
  echo "==> chaos: $label"
  "$@"
}

if [ "$(uname -s)" = "Linux" ] && [ "$(id -u)" = "0" ]; then
  if [ -z "${AIRLOCK_TEST_STATE_BASE:-}" ]; then
    echo "tools/chaos: set AIRLOCK_TEST_STATE_BASE to a POSIX filesystem (ext4) for snapshot/loop state" >&2
    exit 1
  fi
  run_tests "worker kill/restart GC, proxy stop/restart, leak 500" \
    go test -tags integration -count=1 -timeout 300s -v ./internal/worker -run 'TestChaos|TestLeak500CreateDestroy'
  run_tests "redteam disk/network/init-kill/resource cleanup" \
    go test -tags integration -count=1 -timeout 300s -v ./redteam -run 'TestRedteam_(03|15|23|26)'
  run_tests "control-plane crash/DB recovery" \
    go test -tags integration -count=1 -timeout 300s -v ./internal/control/api -run 'TestSnapshotForkCrashRecovery|TestChaosDBDisconnectRecovery|TestReconcileCrashRecoveryCreatingTimeoutAndTTL|TestIdempotencySerialConcurrentAndReap'
else
  if [ ! -f templates/python/build/manifest.json ]; then
    ./templates/python/build.sh
  fi
  docker build -q -t airlock-test:local -f deploy/test/Dockerfile deploy/test >/dev/null
  DB_ARGS=()
  if [ -n "${AIRLOCK_TEST_DATABASE_URL:-}" ]; then
    DB_ARGS+=(-e "AIRLOCK_TEST_DATABASE_URL=$AIRLOCK_TEST_DATABASE_URL")
  else
    # Optional: export AIRLOCK_TEST_DATABASE_URL=postgres://... to run the
    # control-plane crash/DB tests inside the container. Otherwise those tests
    # print explicit skip reasons (Postgres 127.0.0.1:5432 unreachable).
    echo "tools/chaos: AIRLOCK_TEST_DATABASE_URL not set; control-plane DB tests will skip with reason inside container"
  fi
  docker run --rm --privileged --cgroupns=host --add-host=host.docker.internal:host-gateway \
    -v "$ROOT":/src -v airlock-gomod-cache:/go/pkg/mod -w /src \
    -e GOCACHE=/tmp/gocache -e GOFLAGS=-mod=mod "${DB_ARGS[@]}" airlock-test:local bash -c '
      set -e
      for i in $(seq 6 31); do [ -e "/dev/loop$i" ] || mknod "/dev/loop$i" b 7 "$i"; chmod 660 "/dev/loop$i"; done
      truncate -s 4G /state.img
      mkfs.ext4 -q -F /state.img
      mkdir -p /mnt/airlock-state
      if ! mount -o loop /state.img /mnt/airlock-state 2>/dev/null; then
        dev="$(losetup -f --show /state.img)"
        mount "$dev" /mnt/airlock-state
      fi
      chmod 755 /mnt/airlock-state
      export AIRLOCK_TEST_STATE_BASE=/mnt/airlock-state
      echo "==> chaos: worker kill/restart GC, proxy stop/restart, leak 500"
      go test -tags integration -count=1 -timeout 300s -v ./internal/worker -run "TestChaos|TestLeak500CreateDestroy"
      echo "==> chaos: redteam disk/network/init-kill/resource cleanup"
      go test -tags integration -count=1 -timeout 300s -v ./redteam -run "TestRedteam_(03|15|23|26)"
      echo "==> chaos: control-plane crash/DB recovery (skips with reason if Postgres unreachable)"
      go test -tags integration -count=1 -timeout 300s -v ./internal/control/api -run "TestSnapshotForkCrashRecovery|TestChaosDBDisconnectRecovery|TestReconcileCrashRecoveryCreatingTimeoutAndTTL|TestIdempotencySerialConcurrentAndReap"
    '
fi
