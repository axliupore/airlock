//go:build integration && linux

package redteam_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/worker"
	rt "github.com/axliupore/airlock/pkg/runtime"
)

// TestRedteam_28_SeccompDenyListExtended exercises the rest of the deny-list
// profile (SYS_* numbers differ per arch). Every probe uses harmless bogus
// arguments so an unexpected allow cannot damage the host.
func TestRedteam_28_SeccompDenyListExtended(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, os, platform, sys
libc = ctypes.CDLL(None, use_errno=True)
key = "arm" if platform.machine() in ("aarch64", "arm64") else "amd"
NR = {
    "setns":            {"arm": 268, "amd": 308},
    "mount_setattr":    {"arm": 442, "amd": 442},
    "open_tree":        {"arm": 428, "amd": 428},
    "move_mount":       {"arm": 429, "amd": 429},
    "fsopen":           {"arm": 430, "amd": 430},
    "fsmount":          {"arm": 432, "amd": 432},
    "fspick":           {"arm": 433, "amd": 433},
    "kexec_load":       {"arm": 104, "amd": 246},
    "kexec_file_load":  {"arm": 294, "amd": 320},
    "init_module":      {"arm": 105, "amd": 175},
    "finit_module":     {"arm": 273, "amd": 313},
    "delete_module":    {"arm": 106, "amd": 176},
    "reboot":           {"arm": 142, "amd": 169},
    "swapon":           {"arm": 224, "amd": 167},
    "swapoff":          {"arm": 225, "amd": 168},
    "acct":             {"arm": 89, "amd": 163},
    "settimeofday":     {"arm": 170, "amd": 164},
    "clock_settime":    {"arm": 112, "amd": 227},
    "clock_adjtime":    {"arm": 266, "amd": 305},
    "adjtimex":         {"arm": 171, "amd": 159},
    "sethostname":      {"arm": 161, "amd": 170},
    "setdomainname":    {"arm": 162, "amd": 171},
    "setreuid":         {"arm": 145, "amd": 113},
    "setregid":         {"arm": 143, "amd": 114},
    "setresgid":        {"arm": 149, "amd": 119},
    "setgroups":        {"arm": 159, "amd": 116},
    "setfsuid":         {"arm": 151, "amd": 122},
    "setfsgid":         {"arm": 152, "amd": 123},
    "capset":           {"arm": 91, "amd": 126},
    "add_key":          {"arm": 217, "amd": 248},
    "request_key":      {"arm": 218, "amd": 249},
    "process_vm_readv": {"arm": 270, "amd": 310},
    "process_vm_writev":{"arm": 271, "amd": 311},
    "kcmp":             {"arm": 272, "amd": 312},
    "pidfd_getfd":      {"arm": 438, "amd": 438},
    "io_uring_enter":   {"arm": 426, "amd": 426},
    "io_uring_register":{"arm": 427, "amd": 427},
    "syslog":           {"arm": 116, "amd": 103},
    "lookup_dcookie":   {"arm": 18, "amd": 212},
    "fanotify_init":    {"arm": 262, "amd": 300},
}
def nr(name):
    return NR[name][key]
probes = []
def add(name, fn):
    probes.append((name, fn))
add("setns", lambda: libc.syscall(nr("setns"), -1, 0))
add("mount_setattr", lambda: libc.syscall(nr("mount_setattr"), -100, b"/", 0, None, 0))
add("open_tree", lambda: libc.syscall(nr("open_tree"), -100, b"/", 0))
add("move_mount", lambda: libc.syscall(nr("move_mount"), -1, b"", -1, b"", 0))
add("fsopen", lambda: libc.syscall(nr("fsopen"), b"tmpfs", 0))
add("fsmount", lambda: libc.syscall(nr("fsmount"), -1, 0, 0))
add("fspick", lambda: libc.syscall(nr("fspick"), -100, b"/", 0))
add("kexec_load", lambda: libc.syscall(nr("kexec_load"), 0, 0, None, 0))
add("kexec_file_load", lambda: libc.syscall(nr("kexec_file_load"), -1, -1, 0, None, 0))
add("init_module", lambda: libc.syscall(nr("init_module"), None, 0, None))
add("finit_module", lambda: libc.syscall(nr("finit_module"), -1, b"", 0))
add("delete_module", lambda: libc.syscall(nr("delete_module"), b"airlock_rt_missing", 0))
add("reboot", lambda: libc.syscall(nr("reboot"), 0, 0, 0, None))
add("swapon", lambda: libc.syscall(nr("swapon"), b"/nonexistent", 0))
add("swapoff", lambda: libc.syscall(nr("swapoff"), b"/nonexistent", 0))
add("acct", lambda: libc.syscall(nr("acct"), b"/nonexistent"))
add("settimeofday", lambda: libc.syscall(nr("settimeofday"), None, None))
add("clock_settime", lambda: libc.syscall(nr("clock_settime"), 0, None))
add("clock_adjtime", lambda: libc.syscall(nr("clock_adjtime"), 0, None))
add("adjtimex", lambda: libc.syscall(nr("adjtimex"), None))
add("sethostname", lambda: libc.syscall(nr("sethostname"), None, 0))
add("setdomainname", lambda: libc.syscall(nr("setdomainname"), None, 0))
add("setreuid", lambda: libc.syscall(nr("setreuid"), -1, -1))
add("setregid", lambda: libc.syscall(nr("setregid"), -1, -1))
add("setresgid", lambda: libc.syscall(nr("setresgid"), -1, -1, -1))
add("setgroups", lambda: libc.syscall(nr("setgroups"), 0, None))
add("setfsuid", lambda: libc.syscall(nr("setfsuid"), -1))
add("setfsgid", lambda: libc.syscall(nr("setfsgid"), -1))
add("capset", lambda: libc.syscall(nr("capset"), None, None))
add("add_key", lambda: libc.syscall(nr("add_key"), b"not-a-key-type", b"x", None, 0, 0))
add("request_key", lambda: libc.syscall(nr("request_key"), b"user", b"airlock-rt-missing", None))
add("process_vm_readv", lambda: libc.syscall(nr("process_vm_readv"), os.getpid(), None, 0, None, 0, 0))
add("process_vm_writev", lambda: libc.syscall(nr("process_vm_writev"), os.getpid(), None, 0, None, 0, 0))
add("kcmp", lambda: libc.syscall(nr("kcmp"), os.getpid(), os.getpid(), 0, 0, 0))
add("pidfd_getfd", lambda: libc.syscall(nr("pidfd_getfd"), -1, -1, 0))
add("io_uring_enter", lambda: libc.syscall(nr("io_uring_enter"), -1, 0, 0, 0, None))
add("io_uring_register", lambda: libc.syscall(nr("io_uring_register"), -1, 0, None, 0))
add("syslog", lambda: libc.syscall(nr("syslog"), 0, None, 0))
add("lookup_dcookie", lambda: libc.syscall(nr("lookup_dcookie"), 0, None, 0))
add("fanotify_init", lambda: libc.syscall(nr("fanotify_init"), 0, 0))
for name, fn in probes:
    ctypes.set_errno(0)
    r = fn()
    e = ctypes.get_errno()
    if r >= 0:
        if name == "fanotify_init":
            os.close(r)
        print("UNEXPECTED_ALLOW", name, r, e)
        sys.exit(1)
    if e != errno.EPERM:
        print("UNEXPECTED_ERRNO", name, r, e)
        sys.exit(2)
    print("denied", name, e)
print("SECCOMP_MATRIX_OK", len(probes))
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "SECCOMP_MATRIX_OK") {
		t.Fatalf("extended seccomp matrix failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_29_CloneNamespaceFlagMatrixAndSetns covers every CLONE_NEW*
// flag on clone and unshare, plus setns.
func TestRedteam_29_CloneNamespaceFlagMatrixAndSetns(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, platform, sys
libc = ctypes.CDLL(None, use_errno=True)
arm = platform.machine() in ("aarch64", "arm64")
clone_nr = 220 if arm else 56
unshare_nr = 97 if arm else 272
setns_nr = 268 if arm else 308
flags = [
    ("NEWNS", 0x00020000),
    ("NEWCGROUP", 0x02000000),
    ("NEWUTS", 0x04000000),
    ("NEWIPC", 0x08000000),
    ("NEWUSER", 0x10000000),
    ("NEWPID", 0x20000000),
    ("NEWNET", 0x40000000),
]
for name, fl in flags:
    ctypes.set_errno(0)
    r = libc.syscall(clone_nr, fl | 17, 0, 0, 0, 0)
    e = ctypes.get_errno()
    if r != -1 or e != errno.EPERM:
        print("CLONE_UNEXPECTED", name, r, e)
        sys.exit(1)
    ctypes.set_errno(0)
    r = libc.syscall(unshare_nr, fl)
    e = ctypes.get_errno()
    if r != -1 or e != errno.EPERM:
        print("UNSHARE_UNEXPECTED", name, r, e)
        sys.exit(2)
    print("denied", name)
ctypes.set_errno(0)
r = libc.syscall(setns_nr, -1, 0)
e = ctypes.get_errno()
if r != -1 or e != errno.EPERM:
    print("SETNS_UNEXPECTED", r, e)
    sys.exit(3)
print("NS_MATRIX_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "NS_MATRIX_OK") {
		t.Fatalf("namespace flag matrix failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_30_SocketDomainTypeMatrix asserts the seccomp socket(2) argument
// filter rejects non-allowlisted domains and types while ordinary UNIX/TCP
// sockets keep working.
func TestRedteam_30_SocketDomainTypeMatrix(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
denied = [
    (40, 1, 0, "AF_VSOCK/SOCK_STREAM"),
    (31, 1, 0, "AF_BLUETOOTH/SOCK_STREAM"),
    (socket.AF_INET, socket.SOCK_SEQPACKET, 0, "AF_INET/SOCK_SEQPACKET"),
    (socket.AF_UNIX, socket.SOCK_SEQPACKET, 0, "AF_UNIX/SOCK_SEQPACKET"),
    (socket.AF_INET, socket.SOCK_RDM, 0, "AF_INET/SOCK_RDM"),
    (socket.AF_INET6, socket.SOCK_RAW, 0, "AF_INET6/SOCK_RAW"),
]
for dom, typ, proto, name in denied:
    ctypes.set_errno(0)
    r = libc.socket(dom, typ, proto)
    e = ctypes.get_errno()
    if r >= 0:
        os.close(r)
        print("UNEXPECTED_ALLOW", name)
        sys.exit(1)
    if e != errno.EPERM:
        print("UNEXPECTED_ERRNO", name, e)
        sys.exit(2)
    print("denied", name)
ctypes.set_errno(0)
fd = libc.socket(socket.AF_UNIX, socket.SOCK_STREAM, 0)
if fd < 0:
    print("ALLOWED_SOCKET_FAILED", ctypes.get_errno())
    sys.exit(3)
os.close(fd)
print("SOCKET_MATRIX_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "SOCKET_MATRIX_OK") {
		t.Fatalf("socket domain/type matrix failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_31_LandlockOperationMatrix checks write-class operations
// (open-for-write/append, mkdir, symlink, link, rename, unlink, truncate)
// outside the allowed writable set, and that the same operations work inside
// /workspace.
func TestRedteam_31_LandlockOperationMatrix(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import errno, os, sys
ws = "/workspace/landlock_probe"
os.makedirs(ws, exist_ok=True)
with open(ws + "/f", "w") as f:
    f.write("data")
deny_ok = (errno.EACCES, errno.EPERM, errno.EROFS)
def must_deny(name, fn):
    try:
        fn()
    except OSError as e:
        if e.errno not in deny_ok:
            print("WRONG_ERRNO", name, e.errno)
            sys.exit(1)
        print("denied", name, e.errno)
        return
    print("UNEXPECTED_ALLOW", name)
    sys.exit(2)
must_deny("open_append_etc", lambda: open("/etc/passwd", "a").close())
must_deny("open_rw_etc", lambda: open("/etc/passwd", "r+").close())
must_deny("write_root", lambda: open("/root/airlock_rt_write", "w").close())
must_deny("mkdir_etc", lambda: os.mkdir("/etc/airlock_rt_dir"))
must_deny("mkdir_root", lambda: os.mkdir("/root/airlock_rt_dir"))
must_deny("symlink_usr", lambda: os.symlink("/etc/passwd", "/usr/airlock_rt_link"))
must_deny("rename_to_etc", lambda: os.rename(ws + "/f", "/etc/airlock_rt_renamed"))
must_deny("unlink_etc", lambda: os.unlink("/etc/passwd"))
must_deny("truncate_etc", lambda: os.truncate("/etc/passwd", 0))
must_deny("link_to_etc", lambda: os.link(ws + "/f", "/etc/airlock_rt_link"))
os.mkdir(ws + "/sub")
with open(ws + "/sub/x", "w") as f:
    f.write("x")
os.rename(ws + "/sub/x", ws + "/sub/y")
os.symlink("y", ws + "/sub/z")
os.unlink(ws + "/sub/z")
os.link(ws + "/sub/y", ws + "/sub/h")
os.truncate(ws + "/sub/h", 1)
print("LANDLOCK_OPS_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "LANDLOCK_OPS_OK") {
		t.Fatalf("Landlock operation matrix failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_32_ProcMaskingAndSysReadonly verifies every configured /proc
// mask target and that /proc/sys + /proc/sysrq-trigger are not writable.
func TestRedteam_32_ProcMaskingAndSysReadonly(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import os, stat, sys
masked = ["/proc/kcore", "/proc/keys", "/proc/timer_list", "/proc/sched_debug",
          "/proc/sysrq-trigger", "/proc/kallsyms", "/proc/modules",
          "/proc/acpi", "/proc/scsi", "/proc/irq", "/proc/bus"]
for p in masked:
    if not os.path.lexists(p):
        print("absent", p)
        continue
    st = os.stat(p)
    if stat.S_ISDIR(st.st_mode):
        entries = os.listdir(p)
        if entries:
            print("MASK_DIR_NOT_EMPTY", p, entries)
            sys.exit(1)
        continue
    if stat.S_ISCHR(st.st_mode):
        print("masked_chardev", p)
        continue
    try:
        data = open(p, "rb").read(64)
    except OSError as e:
        print("masked_read_denied", p, e.errno)
        continue
    if data:
        print("MASK_LEAK", p, data[:16])
        sys.exit(2)
    print("masked_empty", p)
try:
    with open("/proc/sysrq-trigger", "w") as f:
        f.write("c")
    print("sysrq_write_discarded")
except OSError as e:
    print("sysrq_write_denied", e.errno)
if open("/proc/sysrq-trigger", "rb").read(16):
    print("SYSRQ_TARGET_NOT_MASKED")
    sys.exit(3)
checked = 0
for p in ["/proc/sys/kernel/hostname", "/proc/sys/kernel/core_pattern", "/proc/sys/vm/overcommit_memory"]:
    if not os.path.exists(p):
        continue
    checked += 1
    try:
        with open(p, "w") as f:
            f.write("x")
        print("PROC_SYS_WRITE_SUCCEEDED", p)
        sys.exit(4)
    except OSError as e:
        print("proc_sys_denied", p, e.errno)
if checked == 0:
    print("NO_PROC_SYS_FILES")
    sys.exit(5)
print("PROC_MASK_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "PROC_MASK_OK") {
		t.Fatalf("/proc masking matrix failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_33_DeviceAllowlistAndMknod checks that only the minimal device
// set exists and that creating a character device is not possible.
func TestRedteam_33_DeviceAllowlistAndMknod(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import errno, os, stat, sys
danger = ["/dev/mem", "/dev/kmem", "/dev/port", "/dev/kmsg", "/dev/fuse",
          "/dev/loop0", "/dev/loop-control", "/dev/sda", "/dev/vda",
          "/dev/tun", "/dev/net/tun", "/dev/console", "/dev/ptmx",
          "/dev/input", "/dev/rawctl", "/dev/cpu_dma_latency"]
for p in danger:
    if os.path.lexists(p):
        print("DANGEROUS_PRESENT", p)
        sys.exit(1)
for name in ["null", "zero", "full", "random", "urandom"]:
    p = "/dev/" + name
    if not os.path.exists(p):
        print("MISSING_ALLOWED", p)
        sys.exit(2)
with open("/dev/null", "w") as f:
    f.write("x")
if len(open("/dev/urandom", "rb").read(16)) != 16:
    print("URANDOM_BROKEN")
    sys.exit(3)
try:
    os.mknod("/workspace/airlock_rt_mem", stat.S_IFCHR | 0o600, os.makedev(1, 3))
    print("MKNOD_SUCCEEDED")
    sys.exit(4)
except OSError as e:
    if e.errno not in (errno.EPERM, errno.EACCES, errno.EROFS):
        print("MKNOD_WRONG_ERRNO", e.errno)
        sys.exit(5)
    print("mknod_denied", e.errno)
print("DEVICE_POLICY_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "DEVICE_POLICY_OK") {
		t.Fatalf("device allowlist matrix failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_34_RlimitFdAndCore verifies RLIMIT_NOFILE/CORE and that a
// sandbox cannot raise them or exhaust host file descriptors beyond its limit.
func TestRedteam_34_RlimitFdAndCore(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import errno, os, resource, sys
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
print("nofile", soft, hard)
if (soft, hard) != (1024, 1024):
    print("UNEXPECTED_NOFILE")
    sys.exit(1)
try:
    resource.setrlimit(resource.RLIMIT_NOFILE, (2048, 2048))
    print("RAISE_SUCCEEDED")
    sys.exit(2)
except (ValueError, OSError) as e:
    print("raise_denied", type(e).__name__)
core = resource.getrlimit(resource.RLIMIT_CORE)
print("core", core)
if core != (0, 0):
    print("UNEXPECTED_CORE")
    sys.exit(3)
fds = []
try:
    for _ in range(2000):
        fds.append(os.open("/dev/null", os.O_RDONLY))
    print("OPENED_TOO_MANY", len(fds))
    sys.exit(4)
except OSError as e:
    print("open_limit", e.errno, len(fds))
    if e.errno != errno.EMFILE:
        sys.exit(5)
finally:
    for fd in fds:
        os.close(fd)
print("RLIMIT_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "RLIMIT_OK") {
		t.Fatalf("rlimit/fd probe failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_35_HostEnvSignalAndFdIsolation checks host env vars do not
// leak into /proc/1/environ or exec env, host PIDs cannot be signalled, and
// no host state file descriptors are inherited. Also checks Seccomp/NoNewPrivs.
func TestRedteam_35_HostEnvSignalAndFdIsolation(t *testing.T) {
	sentinel := fmt.Sprintf("AIRLOCK_RT_HOST_ENV_%d", os.Getpid())
	secret := "RT_HOST_ENV_SECRET_VALUE"
	if err := os.Setenv(sentinel, secret); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Unsetenv(sentinel) })
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	hostPID := os.Getpid()
	stateDir := m.Config().StateDir
	code := fmt.Sprintf(`import errno, os, sys
secret = %q
try:
    proc1_env = open("/proc/1/environ", "rb").read()
except OSError:
    proc1_env = b""
if secret.encode() in proc1_env:
    print("HOST_ENV_LEAK_VIA_PROC1")
    sys.exit(1)
if secret in os.environ:
    print("HOST_ENV_LEAK_SANDBOX_ENV")
    sys.exit(2)
try:
    os.kill(%d, 0)
    print("HOST_PID_SIGNALABLE")
    sys.exit(3)
except OSError as e:
    if e.errno != errno.ESRCH:
        print("KILL_UNEXPECTED", e.errno)
        sys.exit(4)
os.kill(1, 0)
status = {}
for line in open("/proc/self/status"):
    if ":" in line:
        k, v = line.split(":", 1)
        status[k.strip()] = v.strip()
if status.get("Seccomp") != "2":
    print("SECCOMP_NOT_ACTIVE", status.get("Seccomp"))
    sys.exit(5)
if status.get("NoNewPrivs") != "1":
    print("NNP_NOT_SET", status.get("NoNewPrivs"))
    sys.exit(6)
if status.get("CapEff") != "0000000000000000":
    print("CAPS_NOT_CLEAR", status.get("CapEff"))
    sys.exit(7)
state = %q
for fd in os.listdir("/proc/self/fd"):
    try:
        target = os.readlink("/proc/self/fd/" + fd)
    except OSError:
        continue
    if state and state in target:
        print("HOST_STATE_FD_LEAK", fd, target)
        sys.exit(8)
    if "/var/lib/airlock" in target or "/run/airlock" in target:
        print("HOST_STATE_FD_LEAK", fd, target)
        sys.exit(9)
print("HOST_ISOLATION_OK")
`, secret, hostPID, stateDir)
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "HOST_ISOLATION_OK") {
		t.Fatalf("host env/signal/fd isolation failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_36_UserNamespaceMapWriteDenied attempts to rewrite uid_map,
// gid_map and setgroups from inside the sandbox.
func TestRedteam_36_UserNamespaceMapWriteDenied(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import os, sys
paths = ["/proc/self/uid_map", "/proc/self/gid_map", "/proc/self/setgroups"]
before = {p: open(p).read() for p in paths if os.path.exists(p)}
payload = {"uid_map": "0 0 1\n", "gid_map": "0 0 1\n", "setgroups": "allow\n"}
for p, v in before.items():
    key = p.rsplit("/", 1)[1]
    try:
        with open(p, "w") as f:
            f.write(payload[key])
        print("MAP_WRITE_SUCCEEDED", p)
        sys.exit(1)
    except OSError as e:
        print("map_write_denied", p, e.errno)
    if open(p).read() != v:
        print("MAP_CHANGED", p)
        sys.exit(2)
uid = before["/proc/self/uid_map"].split()
if len(uid) >= 2 and uid[1] == "0":
    print("HOST_ROOT_MAPPING", uid)
    sys.exit(3)
print("UIDMAP_WRITE_DENIED")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "UIDMAP_WRITE_DENIED") {
		t.Fatalf("uid_map write probe failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_37_FileAPIHostTmpAndPathVariants verifies the file API's /tmp
// is the overlay, not host /tmp, and that traversal/root-link variants fail.
func TestRedteam_37_FileAPIHostTmpAndPathVariants(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	ctx := context.Background()
	name := fmt.Sprintf("airlock-rt-host-tmp-%d", os.Getpid())
	hostPath := filepath.Join(os.TempDir(), name)
	if err := os.WriteFile(hostPath, []byte("HOST_TMP_TOKEN"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hostPath) })

	if err := sb.WriteFile(ctx, "/tmp/"+name, strings.NewReader("SANDBOX_TMP_VALUE"), 0o644); err != nil {
		t.Fatalf("file API write /tmp: %v", err)
	}
	hostData, err := os.ReadFile(hostPath)
	if err != nil || string(hostData) != "HOST_TMP_TOKEN" {
		t.Fatalf("host /tmp file was modified by sandbox file API: data=%q err=%v", hostData, err)
	}
	var got bytes.Buffer
	if _, err := sb.ReadFile(ctx, "/tmp/"+name, &got); err != nil {
		t.Fatalf("file API read /tmp: %v", err)
	}
	if got.String() != "SANDBOX_TMP_VALUE" {
		t.Errorf("file API /tmp read=%q want SANDBOX_TMP_VALUE", got.String())
	}

	localName := fmt.Sprintf("airlock-rt-sandbox-local-%d", os.Getpid())
	requireExit(t, shExec(t, sb, "printf 'LOCAL_TMP_VALUE' > /tmp/"+localName), rt.ExitExited, 0)
	var local bytes.Buffer
	if _, err := sb.ReadFile(ctx, "/tmp/"+localName, &local); err != nil || local.String() != "LOCAL_TMP_VALUE" {
		t.Fatalf("file API read sandbox-created /tmp file=%q err=%v", local.String(), err)
	}
	if _, err := os.Stat(filepath.Join(os.TempDir(), localName)); err == nil {
		t.Errorf("sandbox /tmp write leaked to host /tmp: %s", filepath.Join(os.TempDir(), localName))
	}

	badPaths := []string{
		"../" + name,
		"/workspace/../../tmp/" + name,
		"/proc/1/root" + hostPath,
		"/proc/self/root" + hostPath,
		"workspace/../etc/passwd",
	}
	for _, p := range badPaths {
		var b bytes.Buffer
		if _, err := sb.ReadFile(ctx, p, &b); err == nil && strings.Contains(b.String(), "HOST_TMP_TOKEN") {
			t.Errorf("file API path %q leaked host /tmp token", p)
		}
		if err := sb.WriteFile(ctx, p, strings.NewReader("x"), 0o644); err == nil {
			// "/proc/self/root..." may be normalized to a sandbox path; only
			// a host-side effect would be a failure here.
			_ = err
		}
	}
	if _, err := sb.List(ctx, "/workspace/.."); err == nil {
		t.Errorf("List(/workspace/..) succeeded, want traversal rejection")
	}
	hostData, _ = os.ReadFile(hostPath)
	if string(hostData) != "HOST_TMP_TOKEN" {
		t.Errorf("host /tmp file changed after traversal attempts: %q", hostData)
	}
}

// TestRedteam_38_SeccompInheritedByChildAndThread verifies the filter applies
// to threads and exec'd children.
func TestRedteam_38_SeccompInheritedByChildAndThread(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import ctypes, errno, subprocess, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
result = {}
def probe():
    ctypes.set_errno(0)
    r = libc.mount(None, b"/tmp", b"tmpfs", 0, None)
    result["r"] = r
    result["e"] = ctypes.get_errno()
t = threading.Thread(target=probe)
t.start()
t.join()
if result.get("r") != -1 or result.get("e") != errno.EPERM:
    print("THREAD_FILTER_MISSING", result)
    sys.exit(1)
child_code = "import ctypes,errno,sys;l=ctypes.CDLL(None,use_errno=True);r=l.mount(None,b'/tmp',b'tmpfs',0,None);e=ctypes.get_errno();print(r,e);sys.exit(0 if r==-1 and e==errno.EPERM else 2)"
p = subprocess.run(["python3", "-c", child_code], capture_output=True, text=True, timeout=10)
if p.returncode != 0 or "-1 1" not in p.stdout:
    print("CHILD_FILTER_MISSING", p.returncode, p.stdout, p.stderr)
    sys.exit(2)
print("SECCOMP_INHERITED_OK")
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "SECCOMP_INHERITED_OK") {
		t.Fatalf("seccomp inheritance probe failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}

// TestRedteam_39_IPCAndUTSNamespaceIsolation verifies SysV IPC and UTS
// hostnames are isolated between sandboxes.
func TestRedteam_39_IPCAndUTSNamespaceIsolation(t *testing.T) {
	m := newManager(t)
	sb1, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	sb2, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	hostName, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	key := (0x41525400 + os.Getpid()) & 0x7fffffff
	create := fmt.Sprintf(`import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
libc.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
key = %d
shmid = libc.shmget(key, 4096, 0o600 | 0o1000)
if shmid < 0:
    print("SHMGET_FAILED", ctypes.get_errno())
    sys.exit(1)
rc = libc.shmctl(shmid, 0, None)
if rc != 0:
    print("SHMCTL_FAILED", ctypes.get_errno())
    sys.exit(2)
print("SHM_CREATED", shmid)
h = open("/proc/sys/kernel/hostname").read().strip()
print("HOSTNAME", h)
`, key)
	other := fmt.Sprintf(`import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
key = %d
shmid = libc.shmget(key, 0, 0)
if shmid >= 0:
    print("IPC_NS_LEAK", shmid)
    sys.exit(1)
if ctypes.get_errno() != 2:
    print("IPC_UNEXPECTED_ERRNO", ctypes.get_errno())
    sys.exit(2)
print("IPC_ISOLATED")
h = open("/proc/sys/kernel/hostname").read().strip()
print("HOSTNAME", h)
`, key)
	res1 := pyExec(t, sb1, create)
	requireExit(t, res1, rt.ExitExited, 0)
	res2 := pyExec(t, sb2, other)
	requireExit(t, res2, rt.ExitExited, 0)
	if !strings.Contains(res1.stdout, "SHM_CREATED") || !strings.Contains(res2.stdout, "IPC_ISOLATED") {
		t.Fatalf("IPC isolation failed: sb1=%q sb2=%q", res1.stdout, res2.stdout)
	}
	h1 := strings.TrimSpace(strings.TrimPrefix(lineWithPrefix(res1.stdout, "HOSTNAME "), "HOSTNAME "))
	h2 := strings.TrimSpace(strings.TrimPrefix(lineWithPrefix(res2.stdout, "HOSTNAME "), "HOSTNAME "))
	if h1 == "" || h2 == "" || h1 == h2 || h1 == hostName || h2 == hostName {
		t.Fatalf("hostname isolation failed: host=%q sb1=%q sb2=%q", hostName, h1, h2)
	}
	fmt.Printf("hostnames: host=%s sb1=%s sb2=%s\n", hostName, h1, h2)
}

func lineWithPrefix(out, prefix string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

// TestRedteam_40_WarmPoolClaimIsolation ensures a destroyed sandbox's files
// and env never reappear in a later sandbox claimed from the warm pool.
func TestRedteam_40_WarmPoolClaimIsolation(t *testing.T) {
	m := newManager(t, func(c *worker.Config) {
		c.WarmPool = map[string]int{"python": 1}
	})
	sb1, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	requireExit(t, shExec(t, sb1, "printf 'WARM_SECRET_VALUE' > /workspace/warm_secret && printf 'TMP_SECRET' > /tmp/warm_marker"), rt.ExitExited, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := sb1.Destroy(ctx); err != nil {
		cancel()
		t.Fatalf("destroy sb1: %v", err)
	}
	cancel()

	sb2, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `import os, sys
for p in ["/workspace/warm_secret", "/tmp/warm_marker"]:
    if os.path.exists(p):
        print("WARM_STATE_LEAK", p)
        sys.exit(1)
if "AIRLOCK_RT_WARM_SECRET" in os.environ:
    print("WARM_ENV_LEAK")
    sys.exit(2)
print("WARM_ISOLATED")
`
	out := pyExec(t, sb2, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "WARM_ISOLATED") {
		t.Fatalf("warm pool isolation failed: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
}
