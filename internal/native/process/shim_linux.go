//go:build linux

package process

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unsafe"

	"github.com/axliupore/airlock/internal/native/landlock"
	"github.com/axliupore/airlock/internal/native/seccomp"
	"golang.org/x/sys/unix"
)

const (
	shimSpecFD   = 3
	shimGateFD   = 4
	shimStatusFD = 5
)

const (
	shimExitSetupError = 125
	defaultExecPath    = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// RunShim is the entry point of `airlock-sandbox __exec`.
//
// It blocks on the gate pipe until the worker has placed this process in its
// per-exec cgroup and sent exec_continue, then applies, in order:
//
//	rlimits -> bounding set drop -> identity -> capset(0) -> no_new_privs
//	-> chdir -> Landlock -> seccomp(TSYNC) -> execve
func RunShim() int {
	// The shim runs as sandbox uid 0 and is parked on the gate pipe for a
	// short but attacker-reachable window. Clear dumpability before touching
	// any untrusted input so /proc/<pid>/mem is not writable from inside the
	// sandbox even when kernel.yama.ptrace_scope=0.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "airlock-exec: prctl(PR_SET_DUMPABLE): %v\n", err)
		return 1
	}
	// Keep all setup on one OS thread; the exec replaces the whole process.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Ensure the status pipe is close-on-exec. On successful execve it closes
	// and the init process reads EOF; on setup failure we write an error.
	if _, err := unix.FcntlInt(shimStatusFD, unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "airlock-exec: fcntl(status fd): %v\n", err)
		return 1
	}
	fail := func(err error) int {
		msg := []byte(err.Error())
		if len(msg) > 4096 {
			msg = msg[:4096]
		}
		_, _ = unix.Write(shimStatusFD, msg)
		_, _ = unix.Write(2, []byte("airlock-exec: "+err.Error()+"\n"))
		return shimExitSetupError
	}

	specFile := os.NewFile(shimSpecFD, "shim-spec")
	if specFile == nil {
		return fail(errors.New("invalid spec fd"))
	}
	rawSpec, err := io.ReadAll(specFile)
	_ = specFile.Close()
	if err != nil {
		return fail(fmt.Errorf("read shim spec: %w", err))
	}
	var spec ShimSpec
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		return fail(fmt.Errorf("decode shim spec: %w", err))
	}

	// 0) Wait for the gate byte from __init. EOF means the exec was aborted.
	var b [1]byte
	for {
		n, err := unix.Read(shimGateFD, b[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fail(fmt.Errorf("gate read: %w", err))
		}
		if n == 0 {
			return fail(errors.New("exec gate closed before release"))
		}
		break
	}
	_ = unix.Close(shimGateFD)

	// 1) rlimits.
	if err := applyRlimits(spec.Rlimits); err != nil {
		return fail(err)
	}

	// 2) Identity and capabilities. The bounding set must be emptied while
	// uid 0 still holds CAP_SETPCAP; capset(0) runs after setuid so execve
	// cannot restore any capability.
	if err := dropBoundingSet(); err != nil {
		return fail(err)
	}
	if spec.Identity != nil {
		if err := applyIdentity(spec.Identity.UID, spec.Identity.GID); err != nil {
			return fail(err)
		}
	}
	if err := clearCaps(); err != nil {
		return fail(err)
	}

	// 3) no_new_privs (prerequisite for Landlock and seccomp), dumpable off.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fail(fmt.Errorf("prctl(PR_SET_DUMPABLE): %w", err))
	}
	if err := seccomp.SetNoNewPrivs(); err != nil {
		return fail(err)
	}

	cwd := spec.Cwd
	if cwd == "" {
		cwd = "/"
	}
	env := buildEnvSlice(spec.Env)

	// Resolve argv[0] before installing Landlock/seccomp so the shim's own
	// lookup syscalls cannot be blocked by a strict allow profile.
	target := spec.Argv[0]
	resolved, err := resolveExecutable(target, cwd, env)
	if err != nil {
		return fail(err)
	}

	// 4) chdir before Landlock/seccomp so our own rules cannot block it.
	if err := unix.Chdir(cwd); err != nil {
		return fail(fmt.Errorf("chdir %s: %w", cwd, err))
	}

	// 5) Landlock. Policy is fail-closed: a policy-enabled exec must install
	// every right it relies on (including REFER and TRUNCATE) or fail.
	if spec.Landlock.Enabled {
		if err := landlock.Apply(spec.Landlock); err != nil {
			return fail(err)
		}
	}

	// 6) seccomp with TSYNC across all Go runtime threads.
	if err := seccomp.Install(spec.Seccomp); err != nil {
		return fail(fmt.Errorf("install seccomp: %w", err))
	}

	// 7) execve does not return on success.
	if err := unix.Exec(resolved, spec.Argv, env); err != nil {
		return fail(fmt.Errorf("exec %s: %w", resolved, err))
	}
	return 0
}

func applyRlimits(r RlimitSpec) error {
	nofile := r.Nofile
	if nofile == 0 {
		nofile = 1024
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: nofile, Max: nofile}); err != nil {
		return fmt.Errorf("setrlimit NOFILE: %w", err)
	}
	core := r.Core
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: core, Max: core}); err != nil {
		return fmt.Errorf("setrlimit CORE: %w", err)
	}
	return nil
}

type capHeader struct {
	Version uint32
	PID     int32
}

type capData struct {
	Effective   uint32
	Permitted   uint32
	Inheritable uint32
}

func dropBoundingSet() error {
	last := 40
	if b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap"); err == nil {
		if v, err := parseInt(strings.TrimSpace(string(b))); err == nil && v >= 0 && v < 1024 {
			last = v
		}
	}
	for cap := 0; cap <= last; cap++ {
		err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(cap), 0, 0, 0)
		if err != nil && !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("prctl(PR_CAPBSET_DROP, %d): %w", cap, err)
		}
	}
	return nil
}

func parseInt(s string) (int, error) {
	n := 0
	if s == "" {
		return 0, errors.New("empty int")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("not an integer")
		}
		n = n*10 + int(r-'0')
	}
	return n, nil
}

func applyIdentity(uid, gid uint32) error {
	// setgroups may be permanently denied by GidMappingsEnableSetgroups:false;
	// an empty supplementary group list is best effort.
	if err := unix.Setgroups([]int{}); err != nil && !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := unix.Setgid(int(gid)); err != nil {
		return fmt.Errorf("setgid %d: %w", gid, err)
	}
	if err := unix.Setuid(int(uid)); err != nil {
		return fmt.Errorf("setuid %d: %w", uid, err)
	}
	return nil
}

func clearCaps() error {
	// Ambient capabilities would otherwise be raised back with the capability
	// sets still present on some kernels; clear them explicitly before capset.
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil &&
		!errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("prctl(PR_CAP_AMBIENT_CLEAR_ALL): %w", err)
	}
	hdr := capHeader{Version: 0x20080522} // _LINUX_CAPABILITY_VERSION_3
	data := [2]capData{}
	_, _, errno := unix.Syscall(unix.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("capset(0): %w", errno)
	}
	return nil
}

func buildEnvSlice(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	hasPath := false
	for _, k := range keys {
		if k == "PATH" {
			hasPath = true
		}
		out = append(out, k+"="+env[k])
	}
	if !hasPath {
		out = append(out, "PATH="+defaultExecPath)
	}
	return out
}

func resolveExecutable(prog, cwd string, env []string) (string, error) {
	if prog == "" {
		return "", errors.New("exec: empty argv[0]")
	}
	if strings.ContainsRune(prog, '/') {
		p := prog
		if !filepath.IsAbs(p) {
			p = filepath.Join(cwd, p)
		}
		p = filepath.Clean(p)
		if !isExecutable(p) {
			return "", fmt.Errorf("exec: %s: not found or not executable", p)
		}
		return p, nil
	}
	pathVal := ""
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			pathVal = strings.TrimPrefix(kv, "PATH=")
			break
		}
	}
	if pathVal == "" {
		pathVal = defaultExecPath
	}
	for _, dir := range strings.Split(pathVal, ":") {
		if dir == "" {
			dir = "."
		}
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(cwd, dir)
		}
		cand := filepath.Join(dir, prog)
		if isExecutable(cand) {
			return cand, nil
		}
	}
	return "", fmt.Errorf("exec: %q: executable file not found in $PATH", prog)
}

func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !fi.IsDir() && fi.Mode().Perm()&0o111 != 0
}
