//go:build integration && linux

package worker

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	rt "github.com/axliupore/airlock/pkg/runtime"
)

func TestBasicExecStdioAndCleanup(t *testing.T) {
	m := newTestManager(t)
	sb := newTestSandbox(t, m, defaultTestRes())

	// Stats before any exec: init is in sb-<id>/init. Charge migration can
	// take a moment after the pid is written to cgroup.procs, so poll briefly.
	var st rt.Stats
	deadline := time.Now().Add(2 * time.Second)
	for {
		var err error
		st, err = sb.Stats(context.Background())
		if err != nil {
			t.Fatalf("Stats: %v", err)
		}
		if st.PidsCurrent >= 1 && st.MemoryCurrent > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Stats did not settle: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// stdout, stderr and exit code.
	res := shExec(t, sb, "echo out; echo err >&2; exit 7")
	requireExit(t, res, rt.ExitExited, 7)
	if res.stdout != "out\n" {
		t.Errorf("stdout=%q, want %q", res.stdout, "out\n")
	}
	if res.stderr != "err\n" {
		t.Errorf("stderr=%q, want %q", res.stderr, "err\n")
	}
	if res.exit.PeakMemoryBytes <= 0 {
		t.Errorf("PeakMemoryBytes=%d, want >0", res.exit.PeakMemoryBytes)
	}

	// python3 -c 'print(1)' from the template rootfs.
	res = pyExec(t, sb, "print(1)")
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "1\n" {
		t.Errorf("python stdout=%q, want 1\\n", res.stdout)
	}

	// stdin streaming.
	res = runExec(t, sb, rt.ExecSpec{Argv: []string{"cat"}}, "hello stdin\n")
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "hello stdin\n" {
		t.Errorf("cat stdout=%q", res.stdout)
	}

	// Nonexistent binary is reported as start_error with a diagnostic.
	res = runExec(t, sb, rt.ExecSpec{Argv: []string{"/no/such/binary"}}, "")
	if res.err != nil {
		t.Fatalf("wait error: %v", res.err)
	}
	if res.exit.Reason != rt.ExitStartError {
		t.Fatalf("reason=%s, want start_error (code=%d err=%q stderr=%q)", res.exit.Reason, res.exit.Code, res.exit.Error, res.stderr)
	}
	if res.exit.Error == "" || !strings.Contains(res.exit.Error, "not found") {
		t.Errorf("start_error diagnostic=%q, want mention of not found", res.exit.Error)
	}

	// No leftover per-exec cgroup dirs; only init/ remains.
	names := sandboxCgroupNames(t, sb)
	for _, n := range names {
		if strings.HasPrefix(n, "exec-") {
			t.Errorf("leftover exec cgroup %q after Wait (all=%v)", n, names)
		}
	}
	if !containsString(names, "init") {
		t.Errorf("init cgroup missing: %v", names)
	}

	// Destroy removes dirs, cgroup, mounts and frees the uid range.
	dir := sb.dir
	cgPath := sb.session.Path
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sb.Destroy(ctx); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("sandbox dir %s still exists: %v", dir, err)
	}
	if _, err := os.Stat(cgPath); !os.IsNotExist(err) {
		t.Errorf("sandbox cgroup %s still exists: %v", cgPath, err)
	}
	if mountInfoContains(dir) {
		t.Errorf("mountinfo still mentions sandbox dir %s", dir)
	}
	if n := m.uids.InUse(); n != 0 {
		t.Errorf("uid allocator InUse=%d, want 0", n)
	}
	list, err := m.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Errorf("List after destroy: %+v, want empty", list)
	}
	// Idempotent second Destroy.
	if err := sb.Destroy(ctx); err != nil {
		t.Errorf("second Destroy: %v", err)
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestConcurrentColdCreateHandshake(t *testing.T) {
	m := newTestManager(t)
	const n = 3
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("cc%d-%d", os.Getpid(), i)
			sbAny, err := m.Create(context.Background(), rt.Spec{
				ID: id, Template: "python", Tier: rt.TierNative,
				Network:   rt.NetworkSpec{Mode: rt.NetworkNone},
				Resources: defaultTestRes(),
			})
			if err != nil {
				errs <- fmt.Errorf("create %s: %w", id, err)
				return
			}
			sb := sbAny.(*nativeSandbox)
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = sb.Destroy(ctx)
			}()
			ex, err := sb.Exec(context.Background(), rt.ExecSpec{Argv: []string{"/bin/sh", "-c", "echo ok"}})
			if err != nil {
				errs <- fmt.Errorf("exec %s: %w", id, err)
				return
			}
			res := collectExecRaw(ex, "", 20*time.Second)
			if res.err != nil || res.exit.Reason != rt.ExitExited || res.exit.Code != 0 || res.stdout != "ok\n" {
				errs <- fmt.Errorf("sandbox %s: exit=%+v err=%v stdout=%q stderr=%q", id, res.exit, res.err, res.stdout, res.stderr)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n := m.uids.InUse(); n != 0 {
		t.Errorf("uid allocator InUse=%d after concurrent destroy", n)
	}
}

func TestPythonCompatibility(t *testing.T) {
	m := newTestManager(t)
	sb := newTestSandbox(t, m, defaultTestRes())

	// Write a pytest file through an exec (no file API yet), then run pytest.
	res := shExec(t, sb, `printf '%s\n' 'def test_add():' '    assert 1 + 1 == 2' > /workspace/test_sample.py`)
	requireExit(t, res, rt.ExitExited, 0)
	res = runExec(t, sb, rt.ExecSpec{Argv: []string{"python3", "-m", "pytest", "-q", "/workspace/test_sample.py"}}, "")
	requireExit(t, res, rt.ExitExited, 0)
	if !strings.Contains(res.stdout, "1 passed") {
		t.Errorf("pytest output=%q, want '1 passed'", res.stdout)
	}

	// numpy / pandas import.
	res = pyExec(t, sb, `import numpy, pandas; print("np", numpy.__version__, "pd", pandas.__version__.split(".")[0])`)
	requireExit(t, res, rt.ExitExited, 0)
	if !strings.HasPrefix(res.stdout, "np ") || !strings.Contains(res.stdout, " pd ") {
		t.Errorf("numpy/pandas output=%q", res.stdout)
	}

	// pip install an offline wheel into a writable --target directory.
	res = runExec(t, sb, rt.ExecSpec{Argv: []string{
		"python3", "-m", "pip", "install", "--no-index", "--no-cache-dir",
		"--find-links", "/opt/wheels", "--target", "/workspace/site", "airlock-demo",
	}}, "")
	requireExit(t, res, rt.ExitExited, 0)
	res = runExec(t, sb, rt.ExecSpec{
		Argv: []string{"python3", "-c", "import airlock_demo; print(airlock_demo.hello())"},
		Env:  map[string]string{"PYTHONPATH": "/workspace/site"},
	}, "")
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "hello from airlock_demo\n" {
		t.Errorf("installed wheel output=%q", res.stdout)
	}

	// bash + python subprocess (fork/exec with normal clone flags).
	res = runExec(t, sb, rt.ExecSpec{Argv: []string{"/bin/bash", "-c", "echo bash-ok"}}, "")
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "bash-ok\n" {
		t.Errorf("bash stdout=%q", res.stdout)
	}
	res = pyExec(t, sb, `import subprocess; print(subprocess.check_output(["/bin/echo","sub"]).decode().strip())`)
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "sub\n" {
		t.Errorf("python subprocess stdout=%q", res.stdout)
	}

	// Landlock allows writing /dev/null and the writable dirs.
	res = shExec(t, sb, "echo x >/dev/null && echo x >/workspace/sh && echo x >/tmp/sh && echo x >/dev/shm/sh && echo ok")
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "ok\n" {
		t.Errorf("writable locations output=%q stderr=%q", res.stdout, res.stderr)
	}
	// /var/tmp is DAC-writable (1777) but not in the Landlock allow-list.
	res = shExec(t, sb, "echo x >/var/tmp/sh")
	if res.exit.Reason == rt.ExitExited && res.exit.Code == 0 {
		t.Errorf("/var/tmp write unexpectedly succeeded: %+v", res.exit)
	}
}

func TestOutputTruncation(t *testing.T) {
	m := newTestManager(t, func(c *Config) { c.OutputLimitBytes = 256 })
	sb := newTestSandbox(t, m, defaultTestRes())

	res := runExec(t, sb, rt.ExecSpec{
		Argv: []string{"python3", "-c", `import sys; sys.stdout.write("a"*10000); sys.stderr.write("b"*50)`},
	}, "")
	requireExit(t, res, rt.ExitExited, 0)
	if len(res.stdout) != 256 || strings.Trim(res.stdout, "a") != "" {
		t.Errorf("stdout len=%d, want 256 'a's (prefix %q)", len(res.stdout), res.stdout[:min(20, len(res.stdout))])
	}
	if len(res.stderr) != 50 {
		t.Errorf("stderr len=%d, want 50", len(res.stderr))
	}
	if !res.exit.Truncated {
		t.Error("Exit.Truncated=false, want true")
	}

	res = shExec(t, sb, "echo hi")
	requireExit(t, res, rt.ExitExited, 0)
	if res.exit.Truncated {
		t.Error("small output marked truncated")
	}
}

func TestWorkerPremountedOverlayFallback(t *testing.T) {
	m := newTestManager(t, func(c *Config) { c.OverlayMode = OverlayModeWorker })
	sb := newTestSandbox(t, m, defaultTestRes())
	if !sb.preMounted {
		t.Fatal("expected preMounted=true in worker overlay mode")
	}
	res := shExec(t, sb, "echo worker-overlay-ok")
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "worker-overlay-ok\n" {
		t.Errorf("stdout=%q", res.stdout)
	}
	dir := sb.dir
	merged := sb.merged
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sb.Destroy(ctx); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if mountInfoContains(merged) {
		t.Errorf("pre-mounted overlay %s still visible in mountinfo after destroy", merged)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("sandbox dir still exists: %v", err)
	}
	if n := m.uids.InUse(); n != 0 {
		t.Errorf("uid InUse=%d", n)
	}
}

func TestListAndGCAfterLeak(t *testing.T) {
	m := newTestManager(t)
	sb := newTestSandbox(t, m, defaultTestRes())
	list, err := m.List(context.Background())
	if err != nil || len(list) != 1 || list[0].State != "running" || list[0].ID != sb.id {
		t.Fatalf("List=%+v err=%v", list, err)
	}
	// Simulate leftovers from a crashed worker: a stale directory and a stale
	// cgroup that the live manager does not know about (remove from map).
	staleDir := filepath.Join(m.cfg.StateDir, "sandboxes", "stale1")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "junk"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	staleSess, err := m.cg.CreateSession("stale1", cgroupResources(defaultTestRes()))
	if err != nil {
		t.Fatalf("create stale cgroup: %v", err)
	}
	if err := m.GC(context.Background(), func(id string) bool { return id == sb.id }); err != nil {
		t.Fatalf("GC: %v", err)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Errorf("stale dir still exists after GC: %v", err)
	}
	if _, err := os.Stat(staleSess.Path); !os.IsNotExist(err) {
		t.Errorf("stale cgroup still exists after GC: %v", err)
	}
	// The live sandbox must be untouched and still usable.
	res := shExec(t, sb, "echo still-alive")
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "still-alive\n" {
		t.Errorf("live sandbox stdout=%q", res.stdout)
	}
}
