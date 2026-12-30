#!/usr/bin/env bash
# Run the root-only integration suite on macOS/Windows using a privileged
# Linux container (OrbStack/Docker Desktop). Mirrors `make test-integration`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ ! -f templates/python/build/manifest.json ]; then
  ./templates/python/build.sh
fi

docker build -t airlock-test:local -f deploy/test/Dockerfile deploy/test

# Pass a user-supplied E2E database URL through; otherwise the test itself
# discovers a local Postgres (127.0.0.1 in the container, then
# host.docker.internal on the host) and auto-creates/drops its own database.
RUN_ARGS=(
  --rm --privileged --cgroupns=host
  --add-host=host.docker.internal:host-gateway
  -v "$ROOT":/src -v airlock-gomod-cache:/go/pkg/mod -w /src
  -e GOCACHE=/tmp/gocache -e GOFLAGS=-mod=mod
)
if [ -n "${AIRLOCK_E2E_DATABASE_URL:-}" ]; then
  RUN_ARGS+=(-e "AIRLOCK_E2E_DATABASE_URL=$AIRLOCK_E2E_DATABASE_URL")
fi
docker run "${RUN_ARGS[@]}" airlock-test:local \
  bash -c '
    set -e
    # Docker containers expose only /dev/loop0..5 by default; concurrency
    # tests (fork 5 + base/warm) need more loop devices.
    for i in $(seq 6 63); do
      [ -e "/dev/loop$i" ] || mknod "/dev/loop$i" b 7 "$i"
      chmod 660 "/dev/loop$i"
    done
    # Worker state lives on a loop-mounted ext4 (like a production host):
    # snapshot layer extraction needs mknod for overlay whiteout device nodes
    # and user namespace overlayfs requires a real POSIX filesystem for the
    # shared snapshot lower layers (Docker rootfs is overlayfs and may deny
    # mknod on some Desktop runtimes).
    truncate -s 4G /airlock-state.img
    mkfs.ext4 -q -F /airlock-state.img
    mkdir -p /mnt/airlock-state
    if ! mount -o loop /airlock-state.img /mnt/airlock-state 2>/dev/null; then
      dev="$(losetup -f --show /airlock-state.img)"
      mount "$dev" /mnt/airlock-state
    fi
    chmod 755 /mnt/airlock-state
    export AIRLOCK_TEST_STATE_BASE=/mnt/airlock-state
    go test -tags integration -count=1 -timeout 300s ./internal/native/cgroup ./internal/native/diskquota ./internal/native/initproto ./internal/native/seccomp ./internal/worker
  '
