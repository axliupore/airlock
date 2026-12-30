#!/usr/bin/env bash
# Probe a Linux host/VM for the kernel capabilities Airlock's native sandbox
# engine depends on. Prints a complete report; exits non-zero on critical gaps.
#
# Usage: sudo ./scripts/setup-vm.sh
set -u

FAIL_COUNT=0
WARN_COUNT=0
PYTHON_BIN=""

TMP_BASE=""
TMPFS_MOUNTED=""

ok()   { printf '  [ OK ] %s\n' "$*"; }
info() { printf '  [INFO] %s\n' "$*"; }
warn() { printf '  [WARN] %s\n' "$*"; WARN_COUNT=$((WARN_COUNT + 1)); }
fail() { printf '  [FAIL] %s\n' "$*"; FAIL_COUNT=$((FAIL_COUNT + 1)); }
skip() { printf '  [SKIP] %s\n' "$*"; }
section() { printf '\n== %s ==\n' "$*"; }

cleanup() {
  if [ -n "$TMPFS_MOUNTED" ] && [ -n "$TMP_BASE" ]; then
    umount "$TMPFS_MOUNTED" 2>/dev/null || true
  fi
  if [ -n "$TMP_BASE" ] && [ -d "$TMP_BASE" ]; then
    rm -rf "$TMP_BASE" 2>/dev/null || true
  fi
}
trap cleanup EXIT

read_file() {
  if [ -r "$1" ]; then cat "$1" 2>/dev/null; fi
}

try_overlay() {
  local base="$1"
  local extra_opt="$2"
  rm -rf "$base"
  mkdir -p "$base/lower" "$base/upper" "$base/work" "$base/merged" 2>/dev/null || return 1
  printf 'hello\n' > "$base/lower/hello" 2>/dev/null || return 1
  unshare --user --map-root-user --mount sh -c \
    "mount -t overlay overlay -o lowerdir='$base/lower',upperdir='$base/upper',workdir='$base/work'$extra_opt '$base/merged' >/dev/null 2>&1 && grep -q hello '$base/merged/hello' && touch '$base/merged/new'" \
    >/dev/null 2>&1
}

echo "Airlock VM capability probe"
echo "  time: $(date -u 2>/dev/null || date)"
echo "  host: $(hostname 2>/dev/null || echo unknown)"

section "Platform"
info "$(uname -srmo 2>/dev/null || uname -a)"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  info "distro: ${PRETTY_NAME:-unknown}"
fi
info "user: uid=$(id -u) gid=$(id -g) euid=$(id -un 2>/dev/null || echo '?')"
KVER="$(uname -r)"
KMAJ="$(printf '%s' "$KVER" | sed -E 's/^([0-9]+)\.([0-9]+).*/\1/')"
KMIN="$(printf '%s' "$KVER" | sed -E 's/^([0-9]+)\.([0-9]+).*/\2/')"
if [ "${KMAJ:-0}" -gt 6 ] || { [ "${KMAJ:-0}" -eq 6 ] && [ "${KMIN:-0}" -ge 8 ]; }; then
  ok "kernel $KVER (>= 6.8)"
else
  fail "kernel $KVER is older than 6.8 (baseline requirement)"
fi
if [ "$(id -u)" -eq 0 ]; then
  ok "running as root"
else
  warn "not running as root: the worker needs root for cgroup v2, loop mounts and namespaces"
fi

section "User namespaces"
UU="$(read_file /proc/sys/kernel/unprivileged_userns_clone)"
if [ -n "$UU" ]; then
  if [ "$UU" = "1" ]; then
    ok "kernel.unprivileged_userns_clone=1"
  else
    warn "kernel.unprivileged_userns_clone=0 (winget: kernel.unprivileged_userns_clone=1; root worker can still create userns)"
  fi
else
  info "kernel.unprivileged_userns_clone: not present (upstream/Debian-style sysctl; not required)"
fi
AA="$(read_file /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
if [ -n "$AA" ]; then
  if [ "$AA" = "1" ]; then
    info "kernel.apparmor_restrict_unprivileged_userns=1 (Ubuntu 24.04 AppArmor restriction for unprivileged users; root worker is exempt, unprivileged userns may need an AppArmor profile)"
  else
    ok "kernel.apparmor_restrict_unprivileged_userns=$AA"
  fi
else
  info "kernel.apparmor_restrict_unprivileged_userns: not present"
fi
if command -v unshare >/dev/null 2>&1; then
  UERR="$(unshare --user --map-root-user true 2>&1)"
  if [ $? -eq 0 ]; then
    ok "unshare --user --map-root-user true"
  else
    fail "unshare --user --map-root-user failed: ${UERR:-unknown error}"
  fi
else
  fail "unshare command not found (install util-linux)"
fi

section "Mount namespaces + overlayfs"
if grep -qw overlay /proc/filesystems 2>/dev/null; then
  ok "overlay filesystem present in /proc/filesystems"
else
  fail "overlay filesystem not available (/proc/filesystems lacks overlay; load module or rebuild kernel)"
fi
if grep -qw tmpfs /proc/filesystems 2>/dev/null; then
  ok "tmpfs present in /proc/filesystems"
else
  fail "tmpfs not available (needed for /dev/shm and tmpfs_upper mode)"
fi
if command -v unshare >/dev/null 2>&1; then
  TMP_BASE="$(mktemp -d "${TMPDIR:-/tmp}/airlock-setup.XXXXXX" 2>/dev/null || true)"
  OV_OK=0
  if [ -n "$TMP_BASE" ] && try_overlay "$TMP_BASE/ov" ",userxattr"; then
    ok "overlayfs mount in userns with userxattr works"
    OV_OK=1
  else
    # Retry on a tmpfs base: container/dev environments often run on an
    # overlayfs root, which overlayfs cannot use as upperdir.
    if [ "$(id -u)" -eq 0 ] && [ -n "$TMP_BASE" ] && mkdir -p "$TMP_BASE/tmpfs" 2>/dev/null && mount -t tmpfs tmpfs "$TMP_BASE/tmpfs" 2>/dev/null; then
      TMPFS_MOUNTED="$TMP_BASE/tmpfs"
      if try_overlay "$TMP_BASE/tmpfs/ov" ",userxattr"; then
        ok "overlayfs mount in userns with userxattr works on a tmpfs base"
        info "note: overlay upperdir/workdir must be on ext4/xfs/tmpfs, never on an overlayfs/unsupported fs (use --disk-mode loop or tmpfs)"
        OV_OK=1
      fi
    fi
  fi
  if [ "$OV_OK" -ne 1 ]; then
    fail "overlayfs mount in userns with userxattr failed (needs kernel >= 5.11 userxattr support; fallback: worker pre-mounts overlay with --overlay-mode worker, using chroot instead of pivot_root)"
    if [ -n "$TMP_BASE" ] && try_overlay "$TMP_BASE/ov-nox" ""; then
      info "overlayfs in userns works without userxattr on this host"
    else
      info "overlayfs in userns also failed without userxattr"
    fi
  fi
  if [ "$(id -u)" -eq 0 ]; then
    # Host pre-mount path (fallback): worker mounts overlay as root in its own
    # mount namespace.
    if [ -n "$TMP_BASE" ]; then
      HBASE="$TMP_BASE/hostov"
      if [ -n "$TMPFS_MOUNTED" ]; then HBASE="$TMPFS_MOUNTED/hostov"; fi
      rm -rf "$HBASE"; mkdir -p "$HBASE/lower" "$HBASE/upper" "$HBASE/work" "$HBASE/merged"
      echo hello > "$HBASE/lower/hello"
      if mount -t overlay overlay -o "lowerdir=$HBASE/lower,upperdir=$HBASE/upper,workdir=$HBASE/work" "$HBASE/merged" 2>/dev/null; then
        ok "host-root overlayfs pre-mount (worker fallback) works"
        umount "$HBASE/merged" 2>/dev/null || true
      else
        warn "host-root overlayfs pre-mount failed (worker fallback mode unavailable on this fs)"
      fi
    fi
  fi
else
  fail "unshare unavailable; cannot test overlay in userns"
fi

section "cgroup v2"
CGROUP_ROOT=/sys/fs/cgroup
if [ -r "$CGROUP_ROOT/cgroup.controllers" ]; then
  CTRLS="$(cat "$CGROUP_ROOT/cgroup.controllers")"
  ok "cgroup v2 unified hierarchy (controllers: $CTRLS)"
  for c in memory cpu pids; do
    if printf '%s\n' " $CTRLS " | grep -qw "$c"; then
      ok "controller available: $c"
    else
      fail "controller $c missing from $CGROUP_ROOT/cgroup.controllers"
    fi
  done
  for f in memory.max memory.swap.max memory.current memory.events memory.oom.group cpu.max pids.max cgroup.procs cgroup.subtree_control; do
    if [ -e "$CGROUP_ROOT/$f" ]; then ok "file $f"; else fail "cgroup root missing $f"; fi
  done
  for f in memory.peak pids.peak cgroup.kill cgroup.freeze; do
    if [ -e "$CGROUP_ROOT/$f" ]; then ok "file $f"; else warn "optional cgroup file $f missing (older kernel; some stats/cleanup degrade)"; fi
  done
  if [ "$(id -u)" -eq 0 ]; then
    SUB="$(cat "$CGROUP_ROOT/cgroup.subtree_control" 2>/dev/null || true)"
    info "current $CGROUP_ROOT/cgroup.subtree_control: ${SUB:-<empty>}"
    TEST_SLICE="$CGROUP_ROOT/airlock-setup-$$.slice"
    if mkdir "$TEST_SLICE" 2>/dev/null; then
      ok "cgroup root is writable (created test slice)"
      # Enable controllers in the root if needed; enabling an already-enabled
      # controller is harmless, write only missing ones.
      MISSING=""
      for c in memory cpu pids; do
        case " $SUB " in *" $c "*) ;; *) MISSING="$MISSING +$c" ;; esac
      done
      if [ -n "$MISSING" ]; then
        printf '%s' "$MISSING" > "$CGROUP_ROOT/cgroup.subtree_control" 2>/dev/null || warn "could not enable controllers in $CGROUP_ROOT/cgroup.subtree_control:$MISSING"
      fi
      if mkdir "$TEST_SLICE/leaf" 2>/dev/null && \
         printf '+memory +cpu +pids' > "$TEST_SLICE/cgroup.subtree_control" 2>/dev/null; then
        if printf '67108864' > "$TEST_SLICE/leaf/memory.max" 2>/dev/null && \
           printf '50000 100000' > "$TEST_SLICE/leaf/cpu.max" 2>/dev/null && \
           printf '64' > "$TEST_SLICE/leaf/pids.max" 2>/dev/null; then
          ok "cgroup v2 limits are writable (memory.max/cpu.max/pids.max)"
        else
          fail "writing cgroup leaf limits failed"
        fi
        rmdir "$TEST_SLICE/leaf" 2>/dev/null || true
      else
        fail "could not enable controllers / create leaf cgroup under $TEST_SLICE"
      fi
      rmdir "$TEST_SLICE" 2>/dev/null || true
    else
      fail "cannot create cgroup under $CGROUP_ROOT (run as root with writable cgroup2 mount)"
    fi
  else
    warn "not root: cannot test writing cgroup v2 limits"
  fi
else
  fail "cgroup v2 not mounted at $CGROUP_ROOT/cgroup.controllers"
fi

section "seccomp"
if [ -r /proc/sys/kernel/seccomp/actions_avail ]; then
  ok "seccomp actions_avail: $(tr '\n' ' ' < /proc/sys/kernel/seccomp/actions_avail)"
else
  warn "cannot read /proc/sys/kernel/seccomp/actions_avail; seccomp support uncertain"
fi
if grep -q '^Seccomp:' /proc/self/status 2>/dev/null; then
  ok "Seccomp status field present ($(grep '^Seccomp:' /proc/self/status | tr -s ' '))"
else
  fail "/proc/self/status has no Seccomp field (CONFIG_SECCOMP missing?)"
fi

section "Landlock"
PYTHON_BIN="$(command -v python3 2>/dev/null || true)"
if [ -n "$PYTHON_BIN" ]; then
  LL_OUT="$("$PYTHON_BIN" - <<'PY' 2>/dev/null
import ctypes, errno, platform
libc = ctypes.CDLL(None, use_errno=True)
# landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION=1) on x86_64/arm64 is syscall 444.
r = libc.syscall(444, 0, 0, 1)
if r >= 1:
    print("ABI=%d" % r)
else:
    e = ctypes.get_errno()
    print("ERR=%d" % e)
PY
)"
  case "$LL_OUT" in
    ABI=*)
      ok "Landlock available (ABI v${LL_OUT#ABI=})"
      ;;
    ERR=38|ERR=95)
      fail "Landlock unavailable (ENOSYS/EOPNOTSUPP); shim degrades with airlock_landlock_enabled=0"
      ;;
    *)
      warn "Landlock probe returned unexpected result: ${LL_OUT:-<none>}; assuming unavailable"
      ;;
  esac
  # clone3 availability (informational; profiles map clone3 -> ENOSYS).
  CLONE3_OUT="$("$PYTHON_BIN" - <<'PY' 2>/dev/null
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
ctypes.set_errno(0)
r = libc.syscall(435, 0, 0)
print("ENOSYS" if r == -1 and ctypes.get_errno() == 38 else "AVAILABLE(errno=%d)" % ctypes.get_errno())
PY
)"
  info "clone3 syscall probe: ${CLONE3_OUT:-unknown} (seccomp profiles return ENOSYS for clone3 so libc falls back to clone)"
else
  if grep -qw landlock /sys/kernel/security/lsm 2>/dev/null; then
    ok "landlock present in /sys/kernel/security/lsm (ABI probe skipped: python3 not found)"
  else
    warn "python3 not found; cannot probe Landlock ABI or clone3"
  fi
fi

section "/proc requirements for pid mapping and reaping"
CHILDREN_FOUND=0
for f in /proc/self/task/*/children; do
  if [ -e "$f" ]; then CHILDREN_FOUND=1; break; fi
done
if [ "$CHILDREN_FOUND" -eq 1 ]; then
  ok "/proc/<pid>/task/<tid>/children present (CONFIG_PROC_CHILDREN)"
else
  fail "CONFIG_PROC_CHILDREN missing; worker falls back to scanning /proc/*/status PPid (slower, still supported)"
fi
if grep -q '^NSpid:' /proc/self/status 2>/dev/null; then
  ok "/proc/self/status has NSpid line ($(grep '^NSpid:' /proc/self/status | tr -s ' '))"
else
  fail "/proc/self/status lacks NSpid (CONFIG_PID_NS); host pid mapping for exec_started.ns_pid cannot work"
fi
if [ -d /proc/sys/kernel ]; then
  ok "/proc/sys/kernel readable (procfs mounted)"
else
  fail "/proc not mounted"
fi

section "Disk hard-limit facilities"
if command -v mkfs.ext4 >/dev/null 2>&1; then
  ok "mkfs.ext4 available (loop ext4 disk mode)"
else
  warn "mkfs.ext4 not found: loop disk mode unavailable; use --disk-mode tmpfs"
fi
if [ -e /dev/loop-control ]; then
  ok "/dev/loop-control present"
  LOOPS="$(ls /dev/loop[0-9]* 2>/dev/null | wc -l | tr -d ' ')"
  info "loop block devices: ${LOOPS:-0}"
else
  warn "/dev/loop-control missing: loop disk mode unavailable; use --disk-mode tmpfs"
fi

section "Docker (offline template build only, not required at runtime)"
if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    ok "docker CLI + daemon reachable (for templates/python/build.sh)"
  else
    info "docker CLI present but daemon not reachable (only needed to build templates)"
  fi
else
  info "docker not installed (only needed to build templates)"
fi

printf '\n== Summary ==\n'
printf '  failures: %d, warnings: %d\n' "$FAIL_COUNT" "$WARN_COUNT"
if [ "$FAIL_COUNT" -gt 0 ]; then
  printf '  RESULT: FAILED (fix FAIL items above; fallbacks are described inline)\n'
  exit 1
fi
printf '  RESULT: OK (all critical capabilities present)\n'
exit 0
