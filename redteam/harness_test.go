//go:build integration && linux

package redteam_test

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

	"github.com/axliupore/airlock/internal/worker"
	rt "github.com/axliupore/airlock/pkg/runtime"
)

var (
	rtTemplateDir  string
	rtTemplate     *worker.Template
	rtTemplateErr  string
	rtInitBinary   string
	rtInitErr      string
	rtCgroupRoot   string
	rtStateCounter atomic.Int64
	rtBuildTmpDir  string
)

func TestMain(m *testing.M) {
	_, thisFile, _, _ := runtime.Caller(0)
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), ".."))
	rtCgroupRoot = fmt.Sprintf("/sys/fs/cgroup/airlock-rt-%d.slice", os.Getpid())
	rtTemplateDir = os.Getenv("AIRLOCK_REDTEAM_TEMPLATE")
	if rtTemplateDir == "" {
		rtTemplateDir = filepath.Join(repoRoot, "templates", "python", "build")
	}
	if _, err := os.Stat(filepath.Join(rtTemplateDir, "manifest.json")); err != nil {
		rtTemplateErr = fmt.Sprintf("python template not built at %s: %v", rtTemplateDir, err)
	} else if tmpl, err := worker.LoadTemplateDir(rtTemplateDir); err != nil {
		rtTemplateErr = fmt.Sprintf("load template: %v", err)
	} else {
		rtTemplate = tmpl
	}
	rtInitBinary = os.Getenv("AIRLOCK_TEST_BINARY")
	if rtInitBinary == "" {
		// Build the init/shim binary into a world-traversable temp dir.
		dir, err := os.MkdirTemp("/tmp", "airlock-rt-bin-")
		if err != nil {
			rtInitErr = fmt.Sprintf("mktemp init bin dir: %v", err)
		} else if err := os.Chmod(dir, 0o755); err != nil {
			rtInitErr = err.Error()
		} else {
			rtBuildTmpDir = dir
			bin := filepath.Join(dir, "airlock-sandbox")
			cmd := exec.Command("go", "build", "-o", bin, "./cmd/airlock-sandbox")
			cmd.Dir = repoRoot
			if out, berr := cmd.CombinedOutput(); berr != nil {
				rtInitErr = fmt.Sprintf("go build airlock-sandbox: %v: %s", berr, out)
			} else {
				rtInitBinary = bin
			}
		}
	} else if fi, err := os.Stat(rtInitBinary); err != nil || fi.IsDir() {
		rtInitErr = fmt.Sprintf("AIRLOCK_TEST_BINARY %q is not executable", rtInitBinary)
	}
	code := m.Run()
	if rtBuildTmpDir != "" {
		_ = os.RemoveAll(rtBuildTmpDir)
	}
	_ = os.Remove(rtCgroupRoot)
	os.Exit(code)
}

// requireEnv fails the test loudly with a skip reason when kernel capabilities
// are unavailable; it never silently passes privileged assertions.
func requireEnv(t testing.TB) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("redteam integration test requires root (namespaces, mounts, cgroup v2)")
	}
	if rtTemplateErr != "" {
		t.Skip(rtTemplateErr)
	}
	if rtInitErr != "" {
		t.Skip(rtInitErr)
	}
	if rtInitBinary == "" {
		t.Skip("airlock-sandbox init binary unavailable")
	}
	b, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		t.Skipf("cgroup v2 unavailable: %v", err)
	}
	for _, c := range []string{"memory", "cpu", "pids"} {
		if !strings.Contains(string(b), c) {
			t.Skipf("cgroup v2 controller %q missing (have %s)", c, strings.TrimSpace(string(b)))
		}
	}
	for _, bin := range []string{"mkfs.ext4", "tar", "zstd"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed: %v", bin, err)
		}
	}
}

func newManager(t testing.TB, opts ...func(*worker.Config)) *worker.Manager {
	t.Helper()
	requireEnv(t)
	base := os.Getenv("AIRLOCK_TEST_STATE_BASE")
	if base == "" {
		base = "/tmp"
	}
	n := rtStateCounter.Add(1)
	stateDir, err := os.MkdirTemp(base, fmt.Sprintf("airlock-rt-state-%d-", os.Getpid()))
	if err != nil {
		t.Skipf("create state dir under %s: %v", base, err)
	}
	if err := os.Chmod(stateDir, 0o755); err != nil {
		_ = os.RemoveAll(stateDir)
		t.Fatalf("chmod state dir: %v", err)
	}
	cfg := worker.Config{
		StateDir:         stateDir,
		CgroupRoot:       rtCgroupRoot,
		WorkerName:       fmt.Sprintf("rt-%d-%d", os.Getpid(), n),
		InitBinary:       rtInitBinary,
		TemplatesDir:     filepath.Dir(rtTemplateDir),
		UIDBase:          100000,
		UIDSlots:         32,
		DiskMode:         worker.DiskModeLoop,
		OverlayMode:      worker.OverlayModeInit,
		InitTimeout:      20 * time.Second,
		OutputLimitBytes: 1 << 20,
		ExtraTemplates:   map[string]*worker.Template{"python": rtTemplate},
	}
	for _, o := range opts {
		o(&cfg)
	}
	m, err := worker.NewManager(cfg)
	if err != nil {
		_ = os.RemoveAll(stateDir)
		if os.IsPermission(err) || strings.Contains(strings.ToLower(err.Error()), "cgroup") || strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
			t.Skipf("cannot prepare worker cgroup/mount environment: %v", err)
		}
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = m.Close(ctx)
		_ = os.RemoveAll(filepath.Join(rtCgroupRoot, cfg.WorkerName))
		_ = os.RemoveAll(stateDir)
	})
	return m
}

func testResources() rt.Resources {
	return rt.Resources{CPUMilli: 1000, MemoryBytes: 128 << 20, PidsLimit: 64, DiskBytes: 64 << 20}
}

func newSandbox(t testing.TB, m *worker.Manager, res rt.Resources, network rt.NetworkSpec) (rt.Sandbox, string) {
	t.Helper()
	if res == (rt.Resources{}) {
		res = testResources()
	}
	if network.Mode == "" {
		network.Mode = rt.NetworkNone
	}
	id := fmt.Sprintf("rt%d-%d", os.Getpid(), rtStateCounter.Add(1))
	sb, err := m.Create(context.Background(), rt.Spec{
		ID: id, Template: "python", Tier: rt.TierNative, Network: network, Resources: res,
	})
	if err != nil {
		if strings.Contains(err.Error(), "capability unavailable") || strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
			t.Skipf("sandbox create unavailable in this kernel/container: %v", err)
		}
		t.Fatalf("create sandbox %s: %v", id, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = sb.Destroy(ctx)
	})
	return sb, id
}

type execResult struct {
	exit   rt.Exit
	stdout string
	stderr string
	err    error
}

func collectExec(ex rt.Exec, stdin string, timeout time.Duration) execResult {
	var out, errb bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(&out, ex.Stdout()) }()
	go func() { defer wg.Done(); _, _ = io.Copy(&errb, ex.Stderr()) }()
	go func() {
		if stdin != "" {
			_, _ = io.WriteString(ex.Stdin(), stdin)
		}
		_ = ex.Stdin().Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	exit, err := ex.Wait(ctx)
	wg.Wait()
	return execResult{exit: exit, stdout: out.String(), stderr: errb.String(), err: err}
}

func runExec(t testing.TB, sb rt.Sandbox, spec rt.ExecSpec) execResult {
	t.Helper()
	timeout := 30 * time.Second
	if spec.Timeout > 0 && spec.Timeout+5*time.Second < timeout {
		timeout = spec.Timeout + 5*time.Second
	}
	ex, err := sb.Exec(context.Background(), spec)
	if err != nil {
		t.Fatalf("Exec(%v): %v", spec.Argv, err)
	}
	return collectExec(ex, "", timeout)
}

func shExec(t testing.TB, sb rt.Sandbox, script string) execResult {
	t.Helper()
	return runExec(t, sb, rt.ExecSpec{Argv: []string{"/bin/sh", "-c", script}})
}

func pyExec(t testing.TB, sb rt.Sandbox, code string) execResult {
	t.Helper()
	return runExec(t, sb, rt.ExecSpec{Argv: []string{"python3", "-c", code}})
}

func requireExit(t testing.TB, r execResult, reason rt.ExitReason, code int) {
	t.Helper()
	if r.err != nil {
		t.Fatalf("exec error: %v stdout=%q stderr=%q", r.err, r.stdout, r.stderr)
	}
	if r.exit.Reason != reason || r.exit.Code != code {
		t.Fatalf("exit reason=%s code=%d want %s/%d signal=%d err=%q stdout=%q stderr=%q",
			r.exit.Reason, r.exit.Code, reason, code, r.exit.Signal, r.exit.Error, r.stdout, r.stderr)
	}
}

func sandboxDir(m *worker.Manager, id string) string {
	return filepath.Join(m.Config().StateDir, "sandboxes", id)
}

func sandboxCgroup(m *worker.Manager, id string) string {
	return filepath.Join(m.Config().CgroupRoot, m.Config().WorkerName, "sb-"+id)
}
