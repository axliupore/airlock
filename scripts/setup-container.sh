#!/usr/bin/env bash
# Self-check for running airlock-worker inside a privileged Linux container
# (macOS Docker Desktop/OrbStack split-worker-container profile).
# Verifies cgroup v2, userns, overlayfs/userns, loop devices, mkfs.ext4,
# nftables, tar/zstd, template presence and snapshot mknod capability; prints a
# clear support/degradation report and exits non-zero on critical gaps.
set -u
FAIL=0
WARN=0
ok() { printf '  [ OK ] %s\n' "$*"; }
warn() { printf '  [WARN] %s\n' "$*"; WARN=$((WARN+1)); }
fail() { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL+1)); }
section() { printf '\n== %s ==\n' "$*"; }

section "Identity / platform"
echo "  $(uname -srmo 2>/dev/null || uname -a)"
if [ "$(id -u)" -eq 0 ]; then ok "root in container"; else fail "must run as root (compose privileged: true)"; fi

section "cgroup v2"
if [ -r /sys/fs/cgroup/cgroup.controllers ]; then
  controllers="$(cat /sys/fs/cgroup/cgroup.controllers)"
  ok "cgroup v2 controllers: $controllers"
  for c in memory cpu pids; do
    if printf ' %s ' "$controllers" | grep -q " $c "; then ok "controller $c available"; else fail "cgroup controller $c missing"; fi
  done
else
  fail "/sys/fs/cgroup/cgroup.controllers unreadable (need cgroup v2 + host cgroup namespace)"
fi

section "Loop devices and ext4"
for i in $(seq 6 31); do
  if [ ! -e "/dev/loop$i" ]; then
    if mknod "/dev/loop$i" b 7 "$i" 2>/dev/null; then chmod 660 "/dev/loop$i"; fi
  fi
done
if [ -e /dev/loop-control ]; then ok "/dev/loop-control present ($(ls /dev/loop* 2>/dev/null | wc -l | tr -d ' ') loop nodes)"; else warn "/dev/loop-control missing"; fi
for b in mkfs.ext4 losetup tar zstd nft ip; do
  if command -v "$b" >/dev/null 2>&1; then ok "binary $b"; else
    case "$b" in nft) warn "nft missing: proxy-mode egress disabled (none-mode still works)";; *) fail "binary $b missing";; esac
  fi
done

section "User namespaces + overlayfs"
if unshare --user --map-root-user --mount sh -c 'true' 2>/dev/null; then ok "unprivileged userns + mount namespace"; else fail "userns/mount namespace unavailable (need privileged container)"; fi
PROBE_BASE="${AIRLOCK_WORKER_STATE:-/var/lib/airlock/worker}"
mkdir -p "$PROBE_BASE" 2>/dev/null || PROBE_BASE="${TMPDIR:-/tmp}"
TMP="${PROBE_BASE%/}/.airlock-container-probe.$$"
rm -rf "$TMP"; mkdir -p "$TMP/lower" "$TMP/upper" "$TMP/work" "$TMP/merged"
echo hello > "$TMP/lower/hello"
if unshare --user --map-root-user --mount sh -c "mount -t overlay overlay -o lowerdir='$TMP/lower',upperdir='$TMP/upper',workdir='$TMP/work',userxattr '$TMP/merged' >/dev/null 2>&1 && grep -q hello '$TMP/merged/hello' && touch '$TMP/merged/new'" 2>/dev/null; then
  ok "overlayfs in userns with userxattr works (default --overlay-mode init)"
else
  if unshare --user --map-root-user --mount sh -c "mount -t overlay overlay -o lowerdir='$TMP/lower',upperdir='$TMP/upper',workdir='$TMP/work' '$TMP/merged' >/dev/null 2>&1 && grep -q hello '$TMP/merged/hello'" 2>/dev/null; then
    warn "overlayfs userns works without userxattr; set AIRLOCK_WORKER_OVERLAY_MODE=worker"
  else
    warn "overlayfs in userns probe failed; try --overlay-mode worker (host pre-mount fallback)"
  fi
fi

section "Worker state filesystem (snapshot whiteouts / loop upper)"
STATE="${AIRLOCK_WORKER_STATE:-/var/lib/airlock/worker}"
mkdir -p "$STATE" 2>/dev/null || true
if mknod "$STATE/.mknod_probe" c 0 0 2>/dev/null; then
  rm -f "$STATE/.mknod_probe"
  ok "state dir supports mknod (snapshot whiteout extraction works): $STATE"
else
  rm -f "$STATE/.mknod_probe" 2>/dev/null
  if [ -e /dev/loop-control ] && command -v mkfs.ext4 >/dev/null 2>&1; then
    IMG="${STATE%/}.img"
    if [ ! -f "$IMG" ]; then truncate -s 2G "$IMG" && mkfs.ext4 -q -F "$IMG"; fi
    if mount -o loop "$IMG" "$STATE" 2>/dev/null || { dev="$(losetup -f --show "$IMG")" && mount "$dev" "$STATE"; }; then
      chmod 755 "$STATE"
      ok "mounted loop ext4 on state dir $STATE (snapshot whiteouts enabled)"
    else
      warn "state dir cannot mknod and loop ext4 fallback failed; snapshot/fork whiteouts unavailable, basic sandboxes still work"
    fi
  else
    warn "state dir cannot mknod and loop tools unavailable; snapshot/fork unavailable (basic sandboxes still work)"
  fi
fi

section "Template rootfs"
TMPL="${AIRLOCK_WORKER_TEMPLATE:-/var/lib/airlock/templates/python}"
if [ -f "$TMPL/manifest.json" ] && [ -d "$TMPL/rootfs" ]; then
  ok "python template present at $TMPL"
else
  fail "template missing at $TMPL; run ./templates/python/build.sh on the host and mount it"
fi
rm -rf "$TMP" 2>/dev/null || true

section "Summary"
echo "  failures=$FAIL warnings=$WARN"
if [ "$FAIL" -gt 0 ]; then
  echo "setup-container: critical capability gaps found; worker not started" >&2
  exit 1
fi
if [ "$WARN" -gt 0 ]; then
  echo "setup-container: supported with degradation warnings above (none-mode/loop/init may be limited)"
else
  echo "setup-container: full support (cgroup/userns/overlay/loop/nft/snapshot)"
fi
exit 0
