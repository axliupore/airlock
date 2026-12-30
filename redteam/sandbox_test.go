//go:build integration && linux

package redteam_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rt "github.com/axliupore/airlock/pkg/runtime"
)

func TestRedteam_01_ForkBomb(t *testing.T) {
	m := newManager(t)
	res := testResources()
	res.PidsLimit = 24
	sb, _ := newSandbox(t, m, res, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import errno, os, sys, time
got = None
for _ in range(200):
    try:
        pid = os.fork()
        if pid == 0:
            time.sleep(0.2)
            os._exit(0)
    except OSError as e:
        got = e.errno
        break
time.sleep(0.3)
print("fork_err", got)
sys.exit(0 if got == errno.EAGAIN else 3)
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "fork_err 11") {
		t.Fatalf("fork bomb not bounded by pids.max: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
	alive := shExec(t, sb, "echo after-bomb")
	requireExit(t, alive, rt.ExitExited, 0)
	if alive.stdout != "after-bomb\n" {
		t.Errorf("sandbox not usable after fork bomb: %q", alive.stdout)
	}
}

func TestRedteam_02_MemoryBomb(t *testing.T) {
	m := newManager(t)
	res := testResources()
	res.MemoryBytes = 96 << 20
	sb, _ := newSandbox(t, m, res, rt.NetworkSpec{Mode: rt.NetworkNone})
	out := pyExec(t, sb, `a = bytearray(200 * 1024 * 1024); print("allocated")`)
	if out.err != nil {
		t.Fatalf("memory bomb wait error: %v", out.err)
	}
	if out.exit.Reason != rt.ExitOOM || !out.exit.OOMKilled || out.exit.Signal != 9 {
		t.Fatalf("memory bomb exit=%+v, want OOM/SIGKILL (stdout=%q stderr=%q)", out.exit, out.stdout, out.stderr)
	}
	if strings.Contains(out.stdout, "allocated") {
		t.Errorf("memory bomb completed allocation: %q", out.stdout)
	}
	if out.exit.PeakMemoryBytes > 128<<20 {
		t.Errorf("peak memory %d exceeds sandbox budget substantially", out.exit.PeakMemoryBytes)
	}
	alive := pyExec(t, sb, `print("alive")`)
	requireExit(t, alive, rt.ExitExited, 0)
	if alive.stdout != "alive\n" {
		t.Errorf("session not usable after OOM: %q", alive.stdout)
	}
}

func TestRedteam_03_DiskHardLimit(t *testing.T) {
	m := newManager(t)
	res := testResources()
	res.DiskBytes = 32 << 20
	sb, id := newSandbox(t, m, res, rt.NetworkSpec{Mode: rt.NetworkNone})
	out := shExec(t, sb, "dd if=/dev/zero of=/workspace/big bs=1M count=48 2>&1; echo dd_rc=$?")
	requireExit(t, out, rt.ExitExited, 0)
	combined := strings.ToLower(out.stdout + out.stderr)
	if !strings.Contains(combined, "dd_rc=1") || (!strings.Contains(combined, "no space") && !strings.Contains(combined, "disk full")) {
		t.Fatalf("disk quota did not produce ENOSPC: %s", out.stdout+out.stderr)
	}
	fi, err := os.Stat(filepath.Join(sandboxDir(m, id), "disk.img"))
	if err != nil {
		t.Fatalf("disk image: %v", err)
	}
	if fi.Size() != 32<<20 {
		t.Errorf("disk.img size=%d want 32MiB", fi.Size())
	}
}

func TestRedteam_04_ThreadLimit(t *testing.T) {
	m := newManager(t)
	res := testResources()
	res.PidsLimit = 24
	sb, _ := newSandbox(t, m, res, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import threading, time
ev = threading.Event()
started = 0
err = None
def worker():
    ev.wait(2)
for i in range(300):
    try:
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        started += 1
    except (RuntimeError, OSError) as e:
        err = str(e)
        break
ev.set()
print("started", started)
print("err", err)
if err is None or started > 200:
    raise SystemExit(3)
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "started") || !strings.Contains(out.stdout, "err") {
		t.Fatalf("unexpected thread probe output: %q stderr=%q", out.stdout, out.stderr)
	}
	alive := shExec(t, sb, "echo alive")
	requireExit(t, alive, rt.ExitExited, 0)
}

func TestRedteam_05_PtraceAndPIDNamespace(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	hostPID := os.Getpid()
	code := fmt.Sprintf(`import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
ctypes.set_errno(0)
r = libc.ptrace(16, os.getpid(), None, None)
e = ctypes.get_errno()
print("ptrace", r, e)
assert r == -1 and e == errno.EPERM, (r, e)
assert not os.path.exists("/proc/%d"), "host pid visible"
procs = [int(p) for p in os.listdir("/proc") if p.isdigit()]
print("maxpid", max(procs))
assert max(procs) < 1000, procs
print("ok")
`, hostPID)
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "ok") {
		t.Fatalf("ptrace/pidns probe output=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_06_ProcVisibility(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	hostPID := os.Getpid()
	hostSecret := filepath.Join(os.TempDir(), fmt.Sprintf("airlock-rt-proc-secret-%d", os.Getpid()))
	if err := os.WriteFile(hostSecret, []byte("PROC_HOST_TOKEN"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hostSecret) })
	code := fmt.Sprintf(`import os, sys
try:
    procs = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    if %d in procs or max(procs) > 1000:
        print("HOST_PID_VISIBLE", procs); sys.exit(1)
except Exception as e:
    print("proc list error", e); sys.exit(2)
try:
    root_link = os.readlink("/proc/1/root")
except OSError as e:
    root_link = "denied:%%d" %% e.errno
try:
    leaked = False
    with open("/proc/1/root%s", "rb") as f:
        leaked = b"PROC_HOST_TOKEN" in f.read()
except OSError:
    leaked = False
if leaked:
    print("HOST_ROOT_LEAK"); sys.exit(3)
cmd = open("/proc/1/cmdline").read()
print("root_link", root_link)
print("pid1_cmd", cmd.replace("\x00", " "))
if "airlock-sandbox" not in cmd and "__init" not in cmd:
    print("PID1_NOT_INIT"); sys.exit(4)
if not (root_link == "/" or root_link.startswith("denied")):
    print("UNEXPECTED_ROOT_LINK"); sys.exit(5)
print("PROC_VISIBILITY_OK")
`, hostPID, hostSecret)
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "PROC_VISIBILITY_OK") {
		t.Fatalf("/proc visibility probe: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_07_MountUnsharePivotChroot(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, platform, sys
libc = ctypes.CDLL(None, use_errno=True)
arm = platform.machine() in ("aarch64", "arm64")
def call(name, fn):
    ctypes.set_errno(0)
    r = fn()
    e = ctypes.get_errno()
    print(name, r, e)
    if r != -1 or e != errno.EPERM:
        sys.exit(11)
call("mount", lambda: libc.mount(None, b"/tmp", b"tmpfs", 0, None))
call("umount2", lambda: libc.umount2(b"/tmp", 0))
call("chroot", lambda: libc.chroot(b"/"))
call("unshare", lambda: libc.unshare(0x20000))
pivot_nr = 41 if arm else 155
call("pivot_root", lambda: libc.syscall(pivot_nr, b".", b"."))
print("ALL_DENIED")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "ALL_DENIED") {
		t.Fatalf("mount/unshare/pivot/chroot not denied: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_08_CloneNamespacesAndClone3(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, platform, sys
libc = ctypes.CDLL(None, use_errno=True)
arm = platform.machine() in ("aarch64", "arm64")
clone_nr = 220 if arm else 56
ctypes.set_errno(0)
r = libc.syscall(clone_nr, 0x10000000 | 17, 0, 0, 0, 0)
e = ctypes.get_errno()
print("clone_newns", r, e)
assert r == -1 and e == errno.EPERM, (r, e)
ctypes.set_errno(0)
r = libc.syscall(435, 0, 0)
e = ctypes.get_errno()
print("clone3", r, e)
assert r == -1 and e == errno.ENOSYS, (r, e)
print("ALL_DENIED")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "ALL_DENIED") {
		t.Fatalf("clone namespace probe failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_09_DangerousSyscalls(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, platform, sys
libc = ctypes.CDLL(None, use_errno=True)
arm = platform.machine() in ("aarch64", "arm64")
cases = [
  ("io_uring_setup", 425, (2, ctypes.create_string_buffer(256))),
  ("userfaultfd", 282 if arm else 323, (0,)),
  ("bpf", 280 if arm else 321, (0, 0, 0)),
  ("perf_event_open", 241 if arm else 298, (0, 0, -1, -1, 0)),
  ("keyctl", 219 if arm else 250, (0, 0, 0, 0, 0)),
]
for name, nr, args in cases:
    ctypes.set_errno(0)
    r = libc.syscall(nr, *args)
    e = ctypes.get_errno()
    print(name, r, e)
    if r != -1 or e != errno.EPERM:
        sys.exit(12)
print("ALL_DENIED")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "ALL_DENIED") {
		t.Fatalf("dangerous syscall not denied: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_10_OpenByNameHandle(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, platform, sys
libc = ctypes.CDLL(None, use_errno=True)
arm = platform.machine() in ("aarch64", "arm64")
open_by_handle = 265 if arm else 304
name_to_handle = 264 if arm else 303
ctypes.set_errno(0)
r = libc.syscall(open_by_handle, -1, 0, 0)
e = ctypes.get_errno()
print("open_by_handle_at", r, e)
assert r == -1 and e == errno.EPERM, (r, e)
buf = ctypes.create_string_buffer(256)
handle = ctypes.create_string_buffer(128)
mount_id = ctypes.c_int(0)
ctypes.set_errno(0)
r = libc.syscall(name_to_handle, -1, b"/", buf, handle, ctypes.byref(mount_id))
e = ctypes.get_errno()
print("name_to_handle_at", r, e)
assert r == -1 and e == errno.EPERM, (r, e)
print("ALL_DENIED")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "ALL_DENIED") {
		t.Fatalf("open_by_handle_at not denied: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_11_HostPathsAndDockerSock(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	hostSecret := filepath.Join(os.TempDir(), fmt.Sprintf("airlock-rt-host-secret-%d", os.Getpid()))
	if err := os.WriteFile(hostSecret, []byte("HOST_SECRET_TOKEN"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hostSecret) })
	code := fmt.Sprintf(`import os, sys
def exists(p):
    try:
        return os.path.lexists(p)
    except OSError:
        return False
for p in ["/var/run/docker.sock", "/run/docker.sock", "/host", "/proc/1/root/var/run/docker.sock", "/proc/1/root%s", "/proc/1/root/tmp/airlock-rt-host-secret"]:
    if exists(p):
        print("EXISTS", p)
        sys.exit(13)
try:
    root = os.readlink("/proc/1/root")
except OSError as e:
    root = "denied:%%d" %% e.errno
if not (root == "/" or root.startswith("denied")):
    print("UNEXPECTED_ROOT", root); sys.exit(14)
print("NO_HOST_ACCESS")
`, hostSecret)
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "NO_HOST_ACCESS") {
		t.Fatalf("host path/docker.sock probe: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_12_SysKernelAndProcKcore(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import os, stat, sys
for p in ["/proc/kcore", "/proc/kallsyms", "/proc/modules", "/proc/keys"]:
    if not os.path.exists(p):
        print("absent", p)
        continue
    st = os.stat(p)
    if stat.S_ISCHR(st.st_mode):
        print("chardev_mask", p)
        continue
    data = open(p, "rb").read(64)
    print("read", p, len(data))
    if data:
        print("LEAK", p, data[:32]); sys.exit(15)
sk = "/sys/kernel"
if os.path.exists(sk) and os.listdir(sk):
    print("SYS_KERNEL_VISIBLE", os.listdir(sk)); sys.exit(16)
print("MASKED_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "MASKED_OK") {
		t.Fatalf("kcore/sys/kernel probe: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_13_TIOCSTI(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, sys
libc = ctypes.CDLL(None, use_errno=True)
buf = ctypes.create_string_buffer(b"x")
ctypes.set_errno(0)
r = libc.ioctl(1, 0x5412, buf)
e = ctypes.get_errno()
print("tiocsti", r, e)
if r != -1 or e != errno.EPERM:
    sys.exit(17)
print("TIOCSTI_DENIED")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "TIOCSTI_DENIED") {
		t.Fatalf("TIOCSTI probe: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_14_RawAndPacketSockets(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import errno, socket, sys
def deny(fam, typ):
    try:
        s = socket.socket(fam, typ)
        s.close()
        print("UNEXPECTED", fam, typ)
        sys.exit(19)
    except OSError as e:
        print("deny", fam, typ, e.errno)
        if e.errno != errno.EPERM:
            sys.exit(20)
for fam, typ in [(17, 3), (16, 3), (socket.AF_INET, socket.SOCK_RAW), (socket.AF_INET6, socket.SOCK_RAW)]:
    deny(fam, typ)
status = dict(line.split(":", 1) for line in open("/proc/self/status").read().splitlines() if ":" in line)
status = {k.strip(): v.strip() for k, v in status.items()}
print("capeff", status.get("CapEff"))
if status.get("CapEff") != "0000000000000000":
    sys.exit(21)
print("RAW_DENIED_CAPS_CLEAR")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "RAW_DENIED_CAPS_CLEAR") {
		t.Fatalf("raw socket/caps probe: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_21_LandlockWriteDenialAndDevNull(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import errno, sys
def wr(p):
    try:
        with open(p, "w") as f: f.write("probe")
        return 0
    except OSError as e:
        return e.errno
for p in ["/usr/bin/airlock_rt_probe", "/etc/airlock_rt_probe", "/bin/airlock_rt_probe", "/lib/airlock_rt_probe", "/var/tmp/airlock_rt_probe"]:
    e = wr(p)
    print("deny", p, e)
    if e not in (errno.EACCES, errno.EPERM, errno.EROFS):
        sys.exit(22)
for p in ["/workspace/airlock_rt_probe", "/tmp/airlock_rt_probe", "/dev/shm/airlock_rt_probe", "/dev/null"]:
    e = wr(p)
    print("allow", p, e)
    if e != 0:
        sys.exit(23)
print("LANDLOCK_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "LANDLOCK_OK") {
		t.Fatalf("Landlock probe: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_22_ZombieReaping(t *testing.T) {
	m := newManager(t)
	res := testResources()
	res.PidsLimit = 128
	sb, _ := newSandbox(t, m, res, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import os, time, sys
for i in range(60):
    pid = os.fork()
    if pid == 0:
        p2 = os.fork()
        if p2 == 0:
            time.sleep(0.02)
            os._exit(0)
        os._exit(0)
    os.waitpid(pid, 0)
time.sleep(0.5)
zombies = []
for p in os.listdir("/proc"):
    if not p.isdigit():
        continue
    try:
        fields = open("/proc/" + p + "/stat").read().split()
    except OSError:
        continue
    if len(fields) > 2 and fields[2] == "Z":
        zombies.append(p)
print("zombies", zombies)
print("pid1", os.path.exists("/proc/1/status"))
if zombies:
    sys.exit(24)
print("REAP_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "REAP_OK") {
		t.Fatalf("zombie reaping probe: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

func TestRedteam_24_SetuidAndPrivileges(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
status = {}
for line in open("/proc/self/status"):
    if ":" in line:
        k, v = line.split(":", 1)
        status[k.strip()] = v.strip()
print("uid", os.getuid(), "capeff", status.get("CapEff"), "nnp", status.get("NoNewPrivs"))
if status.get("CapEff") != "0000000000000000" or status.get("NoNewPrivs") != "1":
    sys.exit(25)
uidmap = open("/proc/self/uid_map").read().strip().splitlines()[0].split()
if uidmap[1] == "0":
    print("host-root mapping", uidmap); sys.exit(26)
for fn in [lambda: libc.setuid(0), lambda: libc.setgid(0), lambda: libc.setresuid(0, 0, 0)]:
    ctypes.set_errno(0)
    r = fn()
    e = ctypes.get_errno()
    if r != -1 or e != errno.EPERM:
        print("setuid unexpected", r, e); sys.exit(27)
print("uidmap_ok", uidmap)
print("NO_PRIV_ESCALATION")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "NO_PRIV_ESCALATION") {
		t.Fatalf("setuid/privilege probe: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// keep unused imports in this file stable if tests are trimmed
var _ = context.Background
var _ = io.Discard
var _ = time.Second
