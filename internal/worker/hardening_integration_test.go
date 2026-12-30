//go:build integration && linux

package worker

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/native/seccomp"
	rt "github.com/axliupore/airlock/pkg/runtime"
)

const hardeningPython = `
import ctypes, errno, os, platform, socket, stat, sys

libc = ctypes.CDLL(None, use_errno=True)

def check(name, ok, detail=""):
    if not ok:
        print("FAIL", name, detail)
        sys.exit(10)
    print("OK", name, detail)

def call_errno(fn):
    ctypes.set_errno(0)
    r = fn()
    return r, ctypes.get_errno()

# --- capabilities / no_new_privs / identity ---
status = open("/proc/self/status").read()
fields = {}
for line in status.splitlines():
    if ":" in line:
        k, v = line.split(":", 1)
        fields[k.strip()] = v.strip()
check("uid0", fields.get("Uid", "").split()[0] == "0", fields.get("Uid"))
check("capeff0", fields.get("CapEff") == "0000000000000000", fields.get("CapEff"))
check("capbnd0", fields.get("CapBnd") == "0000000000000000", fields.get("CapBnd"))
check("nnp1", fields.get("NoNewPrivs") == "1", fields.get("NoNewPrivs"))

# --- seccomp: deny list ---
ctypes.set_errno(0)
r = libc.mount(None, b"/tmp", b"tmpfs", 0, None)
check("mount", r == -1 and ctypes.get_errno() == errno.EPERM, ctypes.get_errno())
ctypes.set_errno(0)
r = libc.unshare(0x10000000)
check("unshare", r == -1 and ctypes.get_errno() == errno.EPERM, ctypes.get_errno())
ctypes.set_errno(0)
r = libc.ptrace(0, 0, 0, 0)
check("ptrace", r == -1 and ctypes.get_errno() == errno.EPERM, ctypes.get_errno())
ctypes.set_errno(0)
r = libc.setuid(0)
check("setuid", r == -1 and ctypes.get_errno() == errno.EPERM, ctypes.get_errno())

buf = ctypes.create_string_buffer(256)
ctypes.set_errno(0)
r = libc.syscall(425, 2, buf)  # io_uring_setup
check("io_uring_setup", r == -1 and ctypes.get_errno() == errno.EPERM, ctypes.get_errno())

arm = platform.machine() in ("aarch64", "arm64")
open_by_handle = 265 if arm else 304
ctypes.set_errno(0)
r = libc.syscall(open_by_handle, -1, 0, 0)
check("open_by_handle_at", r == -1 and ctypes.get_errno() == errno.EPERM, ctypes.get_errno())

# clone3 -> ENOSYS so libc falls back to clone()
ctypes.set_errno(0)
r = libc.syscall(435, 0, 0)
check("clone3_enosys", r == -1 and ctypes.get_errno() == errno.ENOSYS, ctypes.get_errno())

# clone with namespace flags -> EPERM; note seccomp checks arg0 before kernel
clone_nr = 220 if arm else 56
ctypes.set_errno(0)
r = libc.syscall(clone_nr, 0x10000000 | 17, 0, 0, 0, 0)
check("clone_newnamespace", r == -1 and ctypes.get_errno() == errno.EPERM, ctypes.get_errno())

# ioctl(TIOCSTI) -> EPERM
ctypes.set_errno(0)
r = libc.ioctl(1, 0x5412, ctypes.create_string_buffer(b"x"))
check("ioctl_tiocsti", r == -1 and ctypes.get_errno() == errno.EPERM, ctypes.get_errno())

# --- seccomp: socket(domain, type) filtering ---
def sock_err(fam, typ):
    try:
        s = socket.socket(fam, typ)
        s.close()
        return 0
    except OSError as e:
        return e.errno

for fam, typ in [(17, 3), (16, 3), (socket.AF_INET, socket.SOCK_RAW), (socket.AF_INET6, socket.SOCK_RAW)]:
    check("socket_deny_%d_%d" % (fam, typ), sock_err(fam, typ) == errno.EPERM, sock_err(fam, typ))
for fam, typ in [(socket.AF_INET, socket.SOCK_STREAM), (socket.AF_INET, socket.SOCK_DGRAM), (socket.AF_UNIX, socket.SOCK_DGRAM), (socket.AF_UNIX, socket.SOCK_STREAM)]:
    check("socket_allow_%d_%d" % (fam, typ), sock_err(fam, typ) == 0, sock_err(fam, typ))

# --- Landlock: write-class restrictions, reads unrestricted ---
def try_write(path):
    try:
        with open(path, "w") as f:
            f.write("x")
        return 0
    except OSError as e:
        return e.errno

e = try_write("/var/tmp/airlock_landlock_probe")
check("landlock_deny_vartmp", e == errno.EACCES, e)
for p in ["/workspace/airlock_ll_probe", "/tmp/airlock_ll_probe", "/dev/shm/airlock_ll_probe", "/dev/null"]:
    check("landlock_allow_" + p, try_write(p) == 0, try_write(p))
e = try_write("/etc/airlock_ll_probe")
check("landlock_deny_etc", e in (errno.EACCES, errno.EPERM, errno.EROFS), e)

# Reads stay open: /proc/self/status, /dev/urandom, /sys cpu info.
check("read_proc", len(open("/proc/self/status").read()) > 0)
check("read_urandom", len(open("/dev/urandom", "rb").read(8)) == 8)
if os.path.exists("/sys/devices/system/cpu/online"):
    check("read_sys_cpu", len(open("/sys/devices/system/cpu/online").read()) > 0)

# --- /proc masking ---
for p in ["/proc/kallsyms", "/proc/modules"]:
    if os.path.exists(p):
        data = open(p, "rb").read()
        check("masked_" + p, data == b"", len(data))
if os.path.exists("/proc/keys"):
    st = os.stat("/proc/keys")
    check("masked_proc_keys_chardev", stat.S_ISCHR(st.st_mode), oct(st.st_mode))

print("ALL_OK")
`

func TestHardeningSeccompLandlockCaps(t *testing.T) {
	m := newTestManager(t)
	sb := newTestSandbox(t, m, defaultTestRes())

	res := pyExec(t, sb, hardeningPython)
	if res.err != nil || res.exit.Reason != rt.ExitExited || res.exit.Code != 0 {
		t.Fatalf("hardening probe failed: exit=%+v err=%v\nstdout:\n%s\nstderr:\n%s", res.exit, res.err, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "ALL_OK") {
		t.Fatalf("hardening probe missing ALL_OK:\n%s\nstderr:\n%s", res.stdout, res.stderr)
	}
}

func TestOOMExecCgroupAndSessionSurvives(t *testing.T) {
	m := newTestManager(t)
	res := defaultTestRes()
	res.MemoryBytes = 96 << 20
	sb := newTestSandbox(t, m, res)

	out := pyExec(t, sb, `a = bytearray(200 * 1024 * 1024); print("allocated")`)
	if out.err != nil {
		t.Fatalf("OOM exec wait error: %v", out.err)
	}
	if out.exit.Reason != rt.ExitOOM || !out.exit.OOMKilled {
		t.Fatalf("exit=%+v, want reason=oom oom_killed=true (stdout=%q stderr=%q)", out.exit, out.stdout, out.stderr)
	}
	if out.exit.Signal != int(syscall.SIGKILL) {
		t.Errorf("signal=%d, want SIGKILL", out.exit.Signal)
	}
	if strings.Contains(out.stdout, "allocated") {
		t.Errorf("OOM exec printed allocated: %q", out.stdout)
	}
	if out.exit.PeakMemoryBytes < 16<<20 {
		t.Errorf("PeakMemoryBytes=%d, want >16MiB for an OOM victim", out.exit.PeakMemoryBytes)
	}

	// Exec-level OOM must be attributed to exec-<id>, not the session parent:
	// the session's own memory.max was never triggered.
	ev, err := sb.session.Events()
	if err != nil {
		t.Fatal(err)
	}
	if ev.OOM != 0 {
		t.Errorf("session local OOM=%d after exec-only OOM, want 0", ev.OOM)
	}
	// Session remains controllable and usable.
	alive := pyExec(t, sb, `print("alive")`)
	requireExit(t, alive, rt.ExitExited, 0)
	if alive.stdout != "alive\n" {
		t.Errorf("alive stdout=%q", alive.stdout)
	}
	names := sandboxCgroupNames(t, sb)
	for _, n := range names {
		if strings.HasPrefix(n, "exec-") {
			t.Errorf("leftover exec cgroup %q after OOM: %v", n, names)
		}
	}
}

func TestParentOOMAttribution(t *testing.T) {
	m := newTestManager(t)
	res := defaultTestRes()
	res.MemoryBytes = 128 << 20
	sb := newTestSandbox(t, m, res)

	code := `import time
a = bytearray(72 * 1024 * 1024)
time.sleep(1.5)
print("done")
`
	ex1, err := sb.Exec(context.Background(), rt.ExecSpec{Argv: []string{"python3", "-c", code}})
	if err != nil {
		t.Fatalf("Exec 1: %v", err)
	}
	// Let exec 1 finish its allocation and sleep before exec 2 allocates, so
	// the session limit is crossed by exactly one additional allocation.
	time.Sleep(800 * time.Millisecond)
	ex2, err := sb.Exec(context.Background(), rt.ExecSpec{Argv: []string{"python3", "-c", code}})
	if err != nil {
		t.Fatalf("Exec 2: %v", err)
	}
	type resCh struct{ r execResult }
	ch := make(chan execResult, 2)
	go func() { ch <- collectExecRaw(ex1, "", 20*time.Second) }()
	go func() { ch <- collectExecRaw(ex2, "", 20*time.Second) }()
	r1 := <-ch
	r2 := <-ch
	results := []execResult{r1, r2}

	oomCount := 0
	okCount := 0
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("exec %d err=%v", i, r.err)
		}
		switch r.exit.Reason {
		case rt.ExitOOM:
			if !r.exit.OOMKilled {
				t.Errorf("exec %d reason oom but OOMKilled=false", i)
			}
			oomCount++
		case rt.ExitExited:
			if r.exit.Code != 0 || r.stdout != "done\n" {
				t.Errorf("exec %d exited code=%d stdout=%q", i, r.exit.Code, r.stdout)
			}
			okCount++
		default:
			t.Errorf("exec %d unexpected exit %+v stdout=%q stderr=%q", i, r.exit, r.stdout, r.stderr)
		}
	}
	if oomCount == 0 || oomCount+okCount != 2 {
		t.Fatalf("parent OOM attribution: oom=%d ok=%d, want >=1 oom and no other outcome (results=%+v %+v)", oomCount, okCount, r1, r2)
	}
	// The session cgroup itself must have triggered OOM (local memory.events).
	sev, err := sb.session.Events()
	if err != nil {
		t.Fatalf("session Events: %v", err)
	}
	if sev.OOM == 0 {
		t.Errorf("session local OOM=%d after parent limit hit, want >0", sev.OOM)
	}
	// Init survived the parent OOM: the session is still alive.
	alive := shExec(t, sb, "echo alive")
	requireExit(t, alive, rt.ExitExited, 0)
	if alive.stdout != "alive\n" {
		t.Errorf("alive stdout=%q", alive.stdout)
	}
}

func TestPidsLimitForkBomb(t *testing.T) {
	m := newTestManager(t)
	res := defaultTestRes()
	res.PidsLimit = 24
	sb := newTestSandbox(t, m, res)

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
print("done")
sys.exit(0 if got == errno.EAGAIN else 3)
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, "fork_err 11") {
		t.Fatalf("fork bomb was not stopped by pids.max: stdout=%q stderr=%q", out.stdout, out.stderr)
	}
	// Session still works after the fork bomb.
	alive := shExec(t, sb, "echo after-bomb")
	requireExit(t, alive, rt.ExitExited, 0)
	if alive.stdout != "after-bomb\n" {
		t.Errorf("alive stdout=%q", alive.stdout)
	}
}

func TestTimeoutKillsEscapedDescendantsAndCancel(t *testing.T) {
	m := newTestManager(t)
	sb := newTestSandbox(t, m, defaultTestRes())

	marker := fmt.Sprintf("airlock_escape_marker_%d", os.Getpid())
	script := fmt.Sprintf(`setsid python3 -c 'import time; time.sleep(300) # %s' </dev/null >/dev/null 2>&1 &
echo spawned
exec sleep 300
`, marker)
	start := time.Now()
	out := runExec(t, sb, rt.ExecSpec{
		Argv:    []string{"/bin/sh", "-c", script},
		Timeout: 900 * time.Millisecond,
	}, "")
	if out.err != nil {
		t.Fatalf("timeout exec err=%v", out.err)
	}
	if out.exit.Reason != rt.ExitTimeout {
		t.Fatalf("exit=%+v, want timeout (stdout=%q stderr=%q)", out.exit, out.stdout, out.stderr)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("timeout took %s", elapsed)
	}
	if pids := scanProcForString(marker); len(pids) > 0 {
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		t.Fatalf("escaped setsid descendant still alive after timeout: pids=%v", pids)
	}
	if !strings.Contains(out.stdout, "spawned") {
		t.Logf("stdout before timeout=%q", out.stdout)
	}
	names := sandboxCgroupNames(t, sb)
	for _, n := range names {
		if strings.HasPrefix(n, "exec-") {
			t.Errorf("leftover exec cgroup %q after timeout: %v", n, names)
		}
	}
	alive := shExec(t, sb, "echo alive")
	requireExit(t, alive, rt.ExitExited, 0)

	// Context cancellation maps to killed and also kills the cgroup.
	ex, err := sb.Exec(context.Background(), rt.ExecSpec{Argv: []string{"sleep", "300"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(250 * time.Millisecond)
		cancel()
	}()
	exit, err := ex.Wait(ctx)
	if err != nil {
		t.Fatalf("canceled wait err=%v", err)
	}
	if exit.Reason != rt.ExitKilled {
		t.Fatalf("canceled exit=%+v, want killed", exit)
	}
	alive = shExec(t, sb, "echo alive2")
	requireExit(t, alive, rt.ExitExited, 0)
}

func TestDiskHardLimitWorker(t *testing.T) {
	for _, mode := range []string{DiskModeLoop, DiskModeTmpfs} {
		t.Run(mode, func(t *testing.T) {
			m := newTestManager(t, func(c *Config) { c.DiskMode = mode })
			res := defaultTestRes()
			res.DiskBytes = 32 << 20
			sb := newTestSandbox(t, m, res)

			// upper/work must be inside the per-sandbox disk mount and on the same fs.
			if !strings.Contains(sb.upper, string(filepath.Separator)+"disk"+string(filepath.Separator)) {
				t.Errorf("upper=%s not under disk/", sb.upper)
			}
			var s1, s2 syscall.Stat_t
			if err := syscall.Stat(sb.upper, &s1); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Stat(sb.work, &s2); err != nil {
				t.Fatal(err)
			}
			if s1.Dev != s2.Dev {
				t.Fatalf("upper dev=%d != work dev=%d", s1.Dev, s2.Dev)
			}

			small := shExec(t, sb, "echo ok >/workspace/small && cat /workspace/small")
			requireExit(t, small, rt.ExitExited, 0)
			if small.stdout != "ok\n" {
				t.Errorf("small write stdout=%q", small.stdout)
			}

			big := shExec(t, sb, "dd if=/dev/zero of=/workspace/big bs=1M count=48 2>&1; echo dd_rc=$?")
			requireExit(t, big, rt.ExitExited, 0)
			combined := big.stdout + big.stderr
			if !strings.Contains(combined, "dd_rc=1") {
				t.Fatalf("dd unexpectedly succeeded under %s hard limit: %s", mode, combined)
			}
			if !strings.Contains(strings.ToLower(combined), "no space") && !strings.Contains(strings.ToLower(combined), "disk full") {
				t.Fatalf("dd failure lacks ENOSPC diagnostic: %s", combined)
			}
			if mode == DiskModeLoop {
				fi, err := os.Stat(filepath.Join(sb.dir, "disk.img"))
				if err != nil {
					t.Fatalf("disk image: %v", err)
				}
				if fi.Size() != 32<<20 {
					t.Errorf("disk.img size=%d, want %d", fi.Size(), 32<<20)
				}
			}

			dir := sb.dir
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := sb.Destroy(ctx); err != nil {
				t.Fatalf("Destroy: %v", err)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("sandbox dir still exists: %v", err)
			}
			if mode == DiskModeLoop {
				deadline := time.Now().Add(2 * time.Second)
				for {
					still := ""
					matches, _ := filepath.Glob("/sys/block/loop*/loop/backing_file")
					for _, p := range matches {
						if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), dir) {
							still = strings.TrimSpace(string(b))
						}
					}
					if still == "" {
						break
					}
					if time.Now().After(deadline) {
						t.Errorf("loop backing file still references %s: %s", dir, still)
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
		})
	}
}

func TestSeccompKillProcessMapsToDenied(t *testing.T) {
	tmpl := *itTemplate
	tmpl.Name = "sigkill"
	tmpl.Seccomp = seccomp.Profile{
		Version:       1,
		Mode:          seccomp.ModeDeny,
		DefaultAction: "allow",
		Rules:         map[string]string{"uname": "kill_process"},
	}
	m := newTestManager(t, func(c *Config) {
		c.ExtraTemplates = map[string]*Template{"python": itTemplate, "sigkill": &tmpl}
	})
	sb := newTestSandboxWithTemplate(t, m, defaultTestRes(), "sigkill")

	out := pyExec(t, sb, `import ctypes; buf = ctypes.create_string_buffer(512); ctypes.CDLL(None).uname(buf); print("survived")`)
	if out.err != nil {
		t.Fatalf("exec wait error: %v", out.err)
	}
	if out.exit.Reason != rt.ExitDenied {
		t.Fatalf("exit=%+v stdout=%q stderr=%q, want reason=denied (SIGSYS -> denied)", out.exit, out.stdout, out.stderr)
	}
	if out.exit.Signal != int(syscall.SIGSYS) {
		t.Errorf("signal=%d, want SIGSYS (%d)", out.exit.Signal, int(syscall.SIGSYS))
	}
	if strings.Contains(out.stdout, "survived") {
		t.Errorf("syscall was not killed: stdout=%q", out.stdout)
	}
	// Session remains usable after a SIGSYS kill.
	alive := shExec(t, sb, "echo ok")
	requireExit(t, alive, rt.ExitExited, 0)
}
