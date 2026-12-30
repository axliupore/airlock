#!/usr/bin/env bash
# Root Ubuntu 24.04 VM integration entrypoint for CI.
#
# Prerequisites: root, kernel >= 6.8 with cgroup v2, userns, overlayfs;
# e2fsprogs, util-linux, tar, zstd, nftables/iproute2, Go; Docker for building
# the python template if templates/python/build is absent; Postgres for
# control-plane DB tests (tests skip explicitly with a reason if unreachable).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ "$(id -u)" != "0" ]; then
  echo "ci-vm: must run as root (sudo ./scripts/ci-vm.sh)" >&2
  exit 1
fi

need_pkgs=()
command -v mkfs.ext4 >/dev/null 2>&1 || need_pkgs+=(e2fsprogs)
command -v losetup >/dev/null 2>&1 || need_pkgs+=(util-linux)
command -v tar >/dev/null 2>&1 || need_pkgs+=(tar)
command -v zstd >/dev/null 2>&1 || need_pkgs+=(zstd)
command -v nft >/dev/null 2>&1 || need_pkgs+=(nftables)
command -v ip >/dev/null 2>&1 || need_pkgs+=(iproute2)
if [ "${#need_pkgs[@]}" -gt 0 ]; then
  echo "==> installing missing packages: ${need_pkgs[*]}"
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${need_pkgs[@]}"
fi

echo "==> capability probe"
./scripts/setup-vm.sh
if [ ! -f templates/python/build/manifest.json ]; then
  if command -v docker >/dev/null 2>&1; then
    ./templates/python/build.sh
  else
    echo "ci-vm: templates/python/build missing and docker not available to build it" >&2
    exit 1
  fi
fi

echo "==> build airlock-sandbox"
mkdir -p bin
go build -o "$ROOT/bin/airlock-sandbox" ./cmd/airlock-sandbox
export AIRLOCK_TEST_BINARY="$ROOT/bin/airlock-sandbox"

# State base must live on a POSIX filesystem that supports mknod for snapshot
# whiteouts and overlayfs userxattr. Try a directory under /var/lib; if mknod
# is refused (e.g. overlay root), create a loop-mounted ext4 state directory.
STATE_IMG=""
STATE_MNT=""
cleanup() {
  if [ -n "$STATE_MNT" ]; then
    umount "$STATE_MNT" 2>/dev/null || true
    rmdir "$STATE_MNT" 2>/dev/null || true
  fi
  if [ -n "$STATE_IMG" ]; then
    rm -f "$STATE_IMG" 2>/dev/null || true
  fi
}
trap cleanup EXIT
STATE_BASE="${AIRLOCK_TEST_STATE_BASE:-/var/lib/airlock-ci-state}"
mkdir -p "$STATE_BASE"
chmod 755 "$STATE_BASE"
if ! mknod "$STATE_BASE/.mknod_probe" c 0 0 2>/dev/null; then
  rm -f "$STATE_BASE/.mknod_probe"
  STATE_IMG="/var/lib/airlock-ci-state.img"
  STATE_MNT="/mnt/airlock-ci-state"
  truncate -s 4G "$STATE_IMG"
  mkfs.ext4 -q -F "$STATE_IMG"
  mkdir -p "$STATE_MNT"
  if ! mount -o loop "$STATE_IMG" "$STATE_MNT" 2>/dev/null; then
    dev="$(losetup -f --show "$STATE_IMG")"
    mount "$dev" "$STATE_MNT"
  fi
  chmod 755 "$STATE_MNT"
  STATE_BASE="$STATE_MNT"
else
  rm -f "$STATE_BASE/.mknod_probe"
fi
export AIRLOCK_TEST_STATE_BASE="$STATE_BASE"
echo "==> state base: $STATE_BASE"

if command -v pg_isready >/dev/null 2>&1; then
  pg_isready -h 127.0.0.1 -p 5432 || echo "ci-vm: Postgres not reachable at 127.0.0.1:5432; control DB tests will skip with reason"
else
  echo "ci-vm: pg_isready not installed; control DB tests will skip explicitly if Postgres is unreachable"
fi

echo "==> unit tests (race)"
go test -race ./...

echo "==> guardrail evaluation report"
go run ./tools/evalguard --evalset guardrail/evalset/ --out /tmp/guardrail-eval.md
diff -u docs/guardrail-eval.md /tmp/guardrail-eval.md

echo "==> control-plane integration (Postgres; explicit skip if unavailable)"
go test -tags integration -count=1 -timeout 300s ./internal/control/...

echo "==> native + worker + redteam integration"
go test -tags integration -count=1 -timeout 600s \
  ./internal/native/cgroup ./internal/native/diskquota ./internal/native/initproto ./internal/native/seccomp \
  ./internal/worker ./redteam
