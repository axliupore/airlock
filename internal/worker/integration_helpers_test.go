//go:build integration && linux

package worker

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/native/cgroup"
	rt "github.com/axliupore/airlock/pkg/runtime"
)

func cgroupResources(r rt.Resources) cgroup.Resources {
	return cgroup.Resources{CPUMilli: r.CPUMilli, MemoryBytes: r.MemoryBytes, PidsLimit: r.PidsLimit}
}

var (
	itTemplateDir  string
	itTemplate     *Template
	itInitBinary   string
	itCgroupRoot   string
	itBuildTmpDir  string
	itStateCounter atomic.Int64
)

func TestMain(m *testing.M) {
	_, thisFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	itCgroupRoot = fmt.Sprintf("/sys/fs/cgroup/airlock-it-%d.slice", os.Getpid())

	itTemplateDir = os.Getenv("AIRLOCK_TEST_TEMPLATE")
	if itTemplateDir == "" {
		itTemplateDir = filepath.Join(repoRoot, "templates", "python", "build")
	}
	itInitBinary = os.Getenv("AIRLOCK_TEST_BINARY")

	if _, err := os.Stat(filepath.Join(itTemplateDir, "manifest.json")); err == nil {
		tmpl, err := LoadTemplateDir(itTemplateDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "integration setup: load template: %v\n", err)
			os.Exit(1)
		}
		itTemplate = tmpl
		if itInitBinary == "" {
			dir, err := os.MkdirTemp("", "airlock-it-bin-")
			if err != nil {
				fmt.Fprintf(os.Stderr, "integration setup: tempdir: %v\n", err)
				os.Exit(1)
			}
			itBuildTmpDir = dir
			// The sandbox user namespace maps container root to a host uid
			// that must traverse this directory to exec __init.
			if err := os.Chmod(dir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "integration setup: chmod bindir: %v\n", err)
				os.Exit(1)
			}
			bin := filepath.Join(dir, "airlock-sandbox")
			cmd := exec.Command("go", "build", "-o", bin, "./cmd/airlock-sandbox")
			cmd.Dir = repoRoot
			cmd.Env = os.Environ()
			if out, err := cmd.CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "integration setup: build airlock-sandbox: %v\n%s\n", err, out)
				os.Exit(1)
			}
			itInitBinary = bin
		}
	}

	code := m.Run()
	if itBuildTmpDir != "" {
		_ = os.RemoveAll(itBuildTmpDir)
	}
	_ = os.Remove(itCgroupRoot)
	os.Exit(code)
}

func requireIntegrationEnv(t testing.TB) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("integration test requires root (needs namespaces, mount and cgroup v2)")
	}
	if itTemplate == nil {
		t.Skipf("python template not built at %s; run templates/python/build.sh", itTemplateDir)
	}
	if itInitBinary == "" {
		t.Skip("AIRLOCK_TEST_BINARY not set and go build failed")
	}
	b, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		t.Skipf("cgroup v2 not available: %v", err)
	}
	for _, c := range []string{"memory", "cpu", "pids"} {
		if !strings.Contains(string(b), c) {
			t.Skipf("cgroup v2 controller %q missing (have %s)", c, strings.TrimSpace(string(b)))
		}
	}
	if _, err := exec.LookPath("mkfs.ext4"); err != nil {
		t.Skip("mkfs.ext4 not found; loop disk mode unavailable")
	}
}

func defaultTestRes() rt.Resources {
	return rt.Resources{
		CPUMilli:    1000,
		MemoryBytes: 128 << 20,
		PidsLimit:   64,
		DiskBytes:   64 << 20,
	}
}

// warmTestRes returns resources that can be served from the warm pool: the
// disk size is left unset so it resolves to the same template/default disk the
// warm container was created with (warm claims require an exact disk match).
func warmTestRes() rt.Resources {
	res := defaultTestRes()
	res.DiskBytes = 0
	return res
}

func newTestManager(t testing.TB, opts ...func(*Config)) *Manager {
	t.Helper()
	requireIntegrationEnv(t)
	n := itStateCounter.Add(1)
	// t.TempDir() creates a 0700 parent that the sandbox's mapped uid cannot
	// traverse; create the state root directly under /tmp (1777) instead.
	stateBase := os.Getenv("AIRLOCK_TEST_STATE_BASE")
	if stateBase == "" {
		stateBase = "/tmp"
	}
	stateDir, err := os.MkdirTemp(stateBase, fmt.Sprintf("airlock-it-state-%d-", os.Getpid()))
	if err != nil {
		t.Fatalf("MkdirTemp state: %v", err)
	}
	if err := os.Chmod(stateDir, 0o755); err != nil {
		t.Fatalf("chmod state: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	cfg := Config{
		StateDir:         stateDir,
		CgroupRoot:       itCgroupRoot,
		WorkerName:       fmt.Sprintf("w-%d-%d", os.Getpid(), n),
		InitBinary:       itInitBinary,
		TemplatesDir:     filepath.Dir(itTemplateDir),
		UIDBase:          100000,
		UIDSlots:         16,
		DiskMode:         DiskModeLoop,
		OverlayMode:      OverlayModeInit,
		InitTimeout:      20 * time.Second,
		OutputLimitBytes: 1 << 20,
		ExtraTemplates:   map[string]*Template{"python": itTemplate},
	}
	for _, o := range opts {
		o(&cfg)
	}
	m, err := NewManager(cfg)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "cgroup") || os.IsPermission(err) {
			t.Skipf("cannot prepare cgroup/mount environment: %v", err)
		}
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() {
		if p := m.cg.WorkerPath(); p != "" {
			_ = os.Remove(p)
		}
	})
	// Runs before the worker cgroup dir removal above (LIFO): stop warm pools
	// and destroy unclaimed warm containers.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = m.Close(ctx)
	})
	return m
}

func newTestSandbox(t testing.TB, m *Manager, res rt.Resources) *nativeSandbox {
	t.Helper()
	return newTestSandboxWithTemplate(t, m, res, "python")
}

func newTestSandboxWithTemplate(t testing.TB, m *Manager, res rt.Resources, templateName string) *nativeSandbox {
	t.Helper()
	id := fmt.Sprintf("sb%d-%d", os.Getpid(), itStateCounter.Add(1))
	sbAny, err := m.Create(context.Background(), rt.Spec{
		ID:        id,
		Template:  templateName,
		Tier:      rt.TierNative,
		Network:   rt.NetworkSpec{Mode: rt.NetworkNone},
		Resources: res,
	})
	if err != nil {
		t.Fatalf("Create sandbox: %v", err)
	}
	sb := sbAny.(*nativeSandbox)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = sb.Destroy(ctx)
	})
	return sb
}

type execResult struct {
	exit   rt.Exit
	stdout string
	stderr string
	err    error
}

func collectExec(t testing.TB, ex rt.Exec, stdin string, waitTimeout time.Duration) execResult {
	t.Helper()
	return collectExecRaw(ex, stdin, waitTimeout)
}

func collectExecRaw(ex rt.Exec, stdin string, waitTimeout time.Duration) execResult {
	var out, errb bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&out, ex.Stdout())
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&errb, ex.Stderr())
	}()
	go func() {
		if stdin != "" {
			_, _ = io.WriteString(ex.Stdin(), stdin)
		}
		_ = ex.Stdin().Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), waitTimeout)
	defer cancel()
	exit, err := ex.Wait(ctx)
	wg.Wait()
	return execResult{exit: exit, stdout: out.String(), stderr: errb.String(), err: err}
}

func runExec(t testing.TB, sb rt.Sandbox, spec rt.ExecSpec, stdin string) execResult {
	t.Helper()
	ex, err := sb.Exec(context.Background(), spec)
	if err != nil {
		t.Fatalf("Exec(%v): %v", spec.Argv, err)
	}
	return collectExec(t, ex, stdin, 30*time.Second)
}

func shExec(t testing.TB, sb rt.Sandbox, script string) execResult {
	t.Helper()
	return runExec(t, sb, rt.ExecSpec{Argv: []string{"/bin/sh", "-c", script}}, "")
}

func pyExec(t testing.TB, sb rt.Sandbox, code string) execResult {
	t.Helper()
	return runExec(t, sb, rt.ExecSpec{Argv: []string{"python3", "-c", code}}, "")
}

func requireExit(t testing.TB, res execResult, reason rt.ExitReason, code int) {
	t.Helper()
	if res.err != nil {
		t.Fatalf("exec error: %v (stdout=%q stderr=%q)", res.err, res.stdout, res.stderr)
	}
	if res.exit.Reason != reason || res.exit.Code != code {
		t.Fatalf("exit reason=%s code=%d, want %s/%d (signal=%d err=%q stdout=%q stderr=%q)",
			res.exit.Reason, res.exit.Code, reason, code, res.exit.Signal, res.exit.Error, res.stdout, res.stderr)
	}
}

func waitForFileGone(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s still exists after %s", path, timeout)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readDirNames(t *testing.T, path string) []string {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", path, err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func sandboxCgroupNames(t *testing.T, sb *nativeSandbox) []string {
	t.Helper()
	if sb.session == nil {
		return nil
	}
	return readDirNames(t, sb.session.Path)
}

func mountInfoContains(s string) bool {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	return strings.Contains(string(b), s)
}

func scanProcForString(marker string) []int {
	var found []int
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, e := range entries {
		pid := 0
		if _, err := fmt.Sscanf(e.Name(), "%d", &pid); err != nil || pid <= 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		if strings.Contains(string(b), marker) {
			found = append(found, pid)
		}
	}
	return found
}
