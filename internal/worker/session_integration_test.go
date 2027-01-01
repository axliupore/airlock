//go:build integration && linux

package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	rt "github.com/axliupore/airlock/pkg/runtime"
)

func TestFileAPIOpenat2PathsSymlinksAndLimits(t *testing.T) {
	m := newTestManager(t, func(c *Config) { c.MaxFileBytes = 1024 })
	sb := newTestSandbox(t, m, defaultTestRes())
	ctx := context.Background()

	// Basic write/read/list.
	if err := sb.WriteFile(ctx, "/workspace/hello.txt", strings.NewReader("hello file api"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	var buf bytes.Buffer
	n, err := sb.ReadFile(ctx, "workspace/hello.txt", &buf)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if n != int64(len("hello file api")) || buf.String() != "hello file api" {
		t.Fatalf("ReadFile n=%d data=%q", n, buf.String())
	}
	entries, err := sb.List(ctx, "/workspace")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.Name == "hello.txt" {
			found = true
			if e.IsDir || e.Size != int64(len("hello file api")) {
				t.Errorf("hello.txt info=%+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("hello.txt not in listing: %+v", entries)
	}
	rootEntries, err := sb.List(ctx, "/")
	if err != nil {
		t.Fatalf("List /: %v", err)
	}
	rootHas := map[string]bool{}
	for _, e := range rootEntries {
		rootHas[e.Name] = true
	}
	if !rootHas["workspace"] || !rootHas["etc"] || !rootHas["usr"] {
		t.Errorf("root listing missing expected dirs: %+v", rootEntries)
	}

	// Executable mode is applied (script with shebang runs).
	if err := sb.WriteFile(ctx, "/workspace/run.sh", strings.NewReader("#!/bin/sh\necho from-file\n"), 0o755); err != nil {
		t.Fatalf("WriteFile script: %v", err)
	}
	res := runExec(t, sb, rt.ExecSpec{Argv: []string{"/workspace/run.sh"}}, "")
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "from-file\n" {
		t.Errorf("script stdout=%q stderr=%q", res.stdout, res.stderr)
	}

	// Path traversal and NUL rejection.
	badPaths := []string{"../etc/passwd", "/workspace/../../etc/passwd", "workspace/../etc/passwd", "/workspace/a\x00b"}
	for _, p := range badPaths {
		if err := sb.WriteFile(ctx, p, strings.NewReader("x"), 0o644); err == nil {
			t.Errorf("WriteFile(%q) succeeded, want rejection", p)
		}
		if _, err := sb.ReadFile(ctx, p, io.Discard); err == nil {
			t.Errorf("ReadFile(%q) succeeded, want rejection", p)
		}
	}

	// Symlinks resolve inside the sandbox root, never to the host.
	res = shExec(t, sb, "ln -s /etc/passwd /workspace/passwd_link && ln -s /etc /workspace/etc_link && ln -s /proc/self/root/etc/passwd /workspace/magic_link")
	requireExit(t, res, rt.ExitExited, 0)
	var linkData, sandboxEtc bytes.Buffer
	if _, err := sb.ReadFile(ctx, "/workspace/passwd_link", &linkData); err != nil {
		t.Fatalf("ReadFile symlink: %v", err)
	}
	if _, err := sb.ReadFile(ctx, "/etc/passwd", &sandboxEtc); err != nil {
		t.Fatalf("ReadFile /etc/passwd: %v", err)
	}
	if linkData.String() != sandboxEtc.String() {
		t.Errorf("symlink escaped rootfs: link=%q etc=%q", linkData.String(), sandboxEtc.String())
	}
	if strings.Contains(linkData.String(), "axliu") {
		t.Errorf("symlink read host /etc/passwd: %q", linkData.String())
	}
	if _, err := sb.ReadFile(ctx, "/workspace/magic_link", io.Discard); err == nil {
		t.Errorf("magic link via /proc/self/root should be blocked by RESOLVE_NO_MAGICLINKS")
	}
	// Trusted writes never follow sandbox-controlled symlinks and stay inside
	// the configured writable subtrees; they must never touch the host /etc.
	if err := sb.WriteFile(ctx, "/workspace/etc_link/airlock_escape", strings.NewReader("inside-rootfs"), 0o644); err == nil {
		t.Errorf("write through in-root /etc symlink succeeded, want rejection")
	}
	if err := sb.WriteFile(ctx, "/etc/airlock_escape", strings.NewReader("inside-rootfs"), 0o644); err == nil {
		t.Errorf("direct write outside writable policy (/etc) succeeded, want rejection")
	}
	if _, err := os.Stat("/etc/airlock_escape"); err == nil {
		t.Errorf("host /etc/airlock_escape was created!")
	}

	// File size limit (1048 bytes > 1024).
	if err := sb.WriteFile(ctx, "/workspace/too_big", bytes.NewReader(make([]byte, 2048)), 0o644); err == nil || !errors.Is(err, errFileTooLarge) {
		t.Errorf("WriteFile oversize err=%v, want errFileTooLarge", err)
	}
	if err := sb.WriteFile(ctx, "/workspace/at_limit", bytes.NewReader(make([]byte, 1024)), 0o644); err != nil {
		t.Errorf("WriteFile 1024 bytes: %v", err)
	}
	res = shExec(t, sb, "dd if=/dev/zero of=/workspace/big_read bs=1 count=0 seek=2048 2>/dev/null")
	requireExit(t, res, rt.ExitExited, 0)
	if _, err := sb.ReadFile(ctx, "/workspace/big_read", io.Discard); err == nil || !errors.Is(err, errFileTooLarge) {
		t.Errorf("ReadFile oversize err=%v, want errFileTooLarge", err)
	}

	// Missing file and invalid list target return errors.
	if _, err := sb.ReadFile(ctx, "/workspace/nope", io.Discard); err == nil {
		t.Error("ReadFile missing succeeded")
	}
	if _, err := sb.List(ctx, "/workspace/hello.txt"); err == nil {
		t.Error("List on a regular file succeeded")
	}
}

func TestFileAPINoSymlinksOption(t *testing.T) {
	m := newTestManager(t, func(c *Config) { c.FileNoSymlinks = true })
	sb := newTestSandbox(t, m, defaultTestRes())
	res := shExec(t, sb, "ln -s /etc/passwd /workspace/passwd_link")
	requireExit(t, res, rt.ExitExited, 0)
	if _, err := sb.ReadFile(context.Background(), "/workspace/passwd_link", io.Discard); err == nil {
		t.Fatal("ReadFile of symlink succeeded with FileNoSymlinks=true, want ELOOP")
	} else if !strings.Contains(err.Error(), "ELOOP") {
		t.Logf("symlink error (expected ELOOP): %v", err)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForOutput(t *testing.T, b *syncBuffer, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if strings.Contains(b.String(), want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("output did not contain %q within %s; got %q", want, timeout, b.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestPTYInteractiveAndResize(t *testing.T) {
	m := newTestManager(t)
	sb := newTestSandbox(t, m, defaultTestRes())
	ctx := context.Background()
	ex, err := sb.Exec(ctx, rt.ExecSpec{Argv: []string{"/bin/sh"}, TTY: true, Rows: 24, Cols: 80})
	if err != nil {
		t.Fatalf("Exec tty: %v", err)
	}
	var out syncBuffer
	var errBuf bytes.Buffer
	var readWG sync.WaitGroup
	readWG.Add(1)
	go func() {
		defer readWG.Done()
		_, _ = io.Copy(&out, ex.Stdout())
	}()
	// Stderr is merged into the PTY stream; Stderr() returns an empty reader.
	if data, _ := io.ReadAll(ex.Stderr()); len(data) != 0 {
		t.Errorf("tty stderr=%q, want empty", data)
	}
	if _, err := io.WriteString(ex.Stdin(), "stty size\n"); err != nil {
		t.Fatalf("write stty size: %v", err)
	}
	waitForOutput(t, &out, "24 80", 5*time.Second)

	if err := ex.Resize(40, 100); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := io.WriteString(ex.Stdin(), "echo AFTER_RESIZE; stty size\n"); err != nil {
		t.Fatalf("write after resize: %v", err)
	}
	waitForOutput(t, &out, "40 100", 5*time.Second)
	if _, err := io.WriteString(ex.Stdin(), "exit\n"); err != nil {
		t.Fatalf("write exit: %v", err)
	}
	exit, err := ex.Wait(ctx)
	readWG.Wait()
	if err != nil {
		t.Fatalf("Wait: %v (stderr=%q)", err, errBuf.String())
	}
	if exit.Reason != rt.ExitExited || exit.Code != 0 {
		t.Fatalf("pty shell exit=%+v output=%q", exit, out.String())
	}
	if !strings.Contains(out.String(), "AFTER_RESIZE") {
		t.Errorf("missing shell output after resize: %q", out.String())
	}
}

func waitWarmReady(t *testing.T, m *Manager, template string, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, st := range m.WarmStats() {
			if st.Template == template && st.Ready >= want {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("warm pool %s did not reach ready=%d: %+v", template, want, m.WarmStats())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWarmPoolClaimReplenishAndClose(t *testing.T) {
	m := newTestManager(t, func(c *Config) { c.WarmPool = map[string]int{"python": 2} })
	ctx := context.Background()
	waitWarmReady(t, m, "python", 2, 10*time.Second)

	// Record initial warm container ids/cgroups for later verification.
	var warmIDs []string
	for _, sb := range m.pools["python"].ready {
		warmIDs = append(warmIDs, sb.id)
	}
	if len(warmIDs) != 2 {
		t.Fatalf("expected 2 warm ready, got %v", warmIDs)
	}

	// Claim with per-sandbox overrides.
	start := time.Now()
	sbAny, err := m.Create(ctx, rt.Spec{
		ID: fmt.Sprintf("warmclaim-%d", os.Getpid()), Template: "python", Tier: rt.TierNative,
		Network:   rt.NetworkSpec{Mode: rt.NetworkNone},
		Resources: warmTestRes(),
		Env:       map[string]string{"AIRLOCK_WARM_PROBE": "yes"},
		Workdir:   "/tmp",
	})
	if err != nil {
		t.Fatalf("warm claim Create: %v", err)
	}
	claimLatency := time.Since(start)
	t.Logf("warm claim latency: %s", claimLatency)
	sb := sbAny.(*nativeSandbox)
	t.Cleanup(func() {
		dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = sb.Destroy(dctx)
	})
	if sb.warm {
		t.Error("claimed sandbox still marked warm")
	}
	var stats WarmPoolStats
	for _, st := range m.WarmStats() {
		if st.Template == "python" {
			stats = st
		}
	}
	if stats.Hits != 1 || stats.Misses != 0 {
		t.Errorf("warm stats after claim: %+v, want hits=1 misses=0", stats)
	}

	// Init pid must be in sb-<id>/init/cgroup.procs.
	procs, err := os.ReadFile(filepath.Join(sb.session.InitPath, "cgroup.procs"))
	if err != nil {
		t.Fatalf("read new init cgroup.procs: %v", err)
	}
	if strings.TrimSpace(string(procs)) == "" {
		t.Fatalf("new sb-<id>/init cgroup is empty")
	}
	// Old sb-warm-* cgroup is pinned by the warm init's cgroup namespace
	// until the claimed sandbox exits; it must be removed by Destroy below.
	oldWarmID := filepath.Base(sb.dir) // dir is sandboxes/warm-<n>
	oldCgroup := filepath.Join(m.cg.WorkerPath(), "sb-"+oldWarmID)
	// Wait: old cgroup id was sb-warm-X where oldWarmID = warm-X.
	if !strings.HasPrefix(oldWarmID, "warm-") {
		t.Errorf("claimed sandbox dir base=%q, expected warm-*", oldWarmID)
	}

	// Per-sandbox go overrides took effect.
	res := runExec(t, sb, rt.ExecSpec{Argv: []string{"/bin/sh", "-c", "echo $AIRLOCK_WARM_PROBE; pwd"}}, "")
	requireExit(t, res, rt.ExitExited, 0)
	if res.stdout != "yes\n/tmp\n" {
		t.Errorf("warm claim env/workdir override stdout=%q stderr=%q", res.stdout, res.stderr)
	}

	// Replenishment: pool should return to 2 ready.
	waitWarmReady(t, m, "python", 2, 10*time.Second)

	// Close destroys all unclaimed warm containers and their cgroups/dirs.
	if err := sb.Destroy(ctx); err != nil {
		t.Fatalf("Destroy claimed: %v", err)
	}
	if _, err := os.Stat(oldCgroup); !os.IsNotExist(err) {
		t.Errorf("old warm cgroup %s still exists after destroy: %v", oldCgroup, err)
	}
	if err := m.Close(ctx); err != nil {
		t.Fatalf("Manager.Close: %v", err)
	}
	for _, st := range m.WarmStats() {
		if st.Ready != 0 {
			t.Errorf("warm stats after Close: %+v", st)
		}
	}
	if entries, err := os.ReadDir(filepath.Join(m.cfg.StateDir, "sandboxes")); err == nil && len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("sandbox dirs left after Close: %v", names)
	}
	if entries, err := os.ReadDir(m.cg.WorkerPath()); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				t.Errorf("cgroup dir left after Close: %s", e.Name())
			}
		}
	}
	if n := m.uids.InUse(); n != 0 {
		t.Errorf("uids InUse=%d after Close, want 0", n)
	}
}

func TestWarmPoolColdFallbackIsCounted(t *testing.T) {
	// Warm pool configured but template with disk larger than warm disk forces cold path.
	m := newTestManager(t, func(c *Config) {
		c.WarmPool = map[string]int{"python": 1}
	})
	waitWarmReady(t, m, "python", 1, 10*time.Second)
	res := defaultTestRes()
	res.DiskBytes = 512 << 20 // larger than template disk (256MiB) -> cold fallback
	sb := newTestSandbox(t, m, res)
	var stats WarmPoolStats
	for _, st := range m.WarmStats() {
		if st.Template == "python" {
			stats = st
		}
	}
	if stats.Misses < 1 {
		t.Errorf("warm stats=%+v, want misses>=1 for cold fallback", stats)
	}
	out := shExec(t, sb, "echo ok")
	requireExit(t, out, rt.ExitExited, 0)
}

func TestWarmPoolSmallerDiskFallsBackToCold(t *testing.T) {
	// A disk request smaller than the warm container's disk must not be served
	// from the warm pool: the warm image cannot shrink, so claiming it would
	// silently over-provision disk beyond the requested quota.
	m := newTestManager(t, func(c *Config) {
		c.WarmPool = map[string]int{"python": 1}
	})
	waitWarmReady(t, m, "python", 1, 10*time.Second)
	res := defaultTestRes()
	res.DiskBytes = 32 << 20
	sb := newTestSandbox(t, m, res)
	var stats WarmPoolStats
	for _, st := range m.WarmStats() {
		if st.Template == "python" {
			stats = st
		}
	}
	if stats.Misses < 1 || stats.Hits != 0 {
		t.Errorf("warm stats=%+v, want misses>=1 hits=0 for smaller-disk cold fallback", stats)
	}
	if sb.resources.DiskBytes != res.DiskBytes {
		t.Errorf("sandbox disk_bytes=%d, want %d", sb.resources.DiskBytes, res.DiskBytes)
	}
	imgInfo, err := os.Stat(filepath.Join(sb.dir, "disk.img"))
	if err != nil {
		t.Fatalf("stat disk image: %v", err)
	}
	if imgInfo.Size() != res.DiskBytes {
		t.Errorf("disk image size=%d, want %d", imgInfo.Size(), res.DiskBytes)
	}
	out := shExec(t, sb, "echo ok")
	requireExit(t, out, rt.ExitExited, 0)
}

func TestGCAfterInitKilled(t *testing.T) {
	m := newTestManager(t)
	sb := newTestSandbox(t, m, defaultTestRes())
	dir := sb.dir
	cgPath := sb.session.Path
	// Simulate crash: kill -9 __init and never call Destroy.
	if err := sb.cmd.Process.Kill(); err != nil {
		t.Fatalf("kill init: %v", err)
	}
	waitDead := time.Now().Add(5 * time.Second)
	for {
		sb.mu.Lock()
		dead := sb.dead
		sb.mu.Unlock()
		if dead {
			break
		}
		if time.Now().After(waitDead) {
			t.Fatal("sandbox not marked dead after init kill")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// New worker manager simulates restart: same state dir / cgroup worker.
	m2, err := NewManager(Config{
		StateDir: m.cfg.StateDir, CgroupRoot: itCgroupRoot, WorkerName: m.cfg.WorkerName,
		InitBinary: itInitBinary, ExtraTemplates: map[string]*Template{"python": itTemplate},
	})
	if err != nil {
		t.Fatalf("restarted NewManager: %v", err)
	}
	if err := m2.GC(context.Background(), func(string) bool { return false }); err != nil {
		t.Fatalf("GC: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("sandbox dir %s still exists after GC: %v", dir, err)
	}
	if _, err := os.Stat(cgPath); !os.IsNotExist(err) {
		t.Errorf("sandbox cgroup %s still exists after GC: %v", cgPath, err)
	}
	if mountInfoContains(dir) {
		t.Errorf("mountinfo still contains %s", dir)
	}
	// Old manager's bookkeeping is stale; drop it so its cleanup doesn't mask
	// a GC failure.
	m.mu.Lock()
	delete(m.sandboxes, sb.id)
	m.mu.Unlock()
	_ = sb
}

func TestConcurrentExecsInSameSandbox(t *testing.T) {
	m := newTestManager(t)
	sb := newTestSandbox(t, m, defaultTestRes())
	type out struct {
		i   int
		id  string
		res execResult
	}
	const n = 4
	ch := make(chan out, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			script := fmt.Sprintf("sleep 0.%d; printf 'out-%d'; echo err-%d >&2; exit %d", (n-i)*2, i, i, i+1)
			ex, err := sb.Exec(context.Background(), rt.ExecSpec{Argv: []string{"/bin/sh", "-c", script}})
			if err != nil {
				ch <- out{i: i, res: execResult{err: err}}
				return
			}
			ch <- out{i: i, id: ex.ID(), res: collectExecRaw(ex, "", 20*time.Second)}
		}(i)
	}
	ids := map[string]bool{}
	for k := 0; k < n; k++ {
		o := <-ch
		if o.res.err != nil {
			t.Fatalf("exec %d err=%v", o.i, o.res.err)
		}
		if o.res.exit.Reason != rt.ExitExited || o.res.exit.Code != o.i+1 {
			t.Errorf("exec %d exit=%+v", o.i, o.res.exit)
		}
		wantOut := fmt.Sprintf("out-%d", o.i)
		wantErr := fmt.Sprintf("err-%d\n", o.i)
		if o.res.stdout != wantOut || o.res.stderr != wantErr {
			t.Errorf("exec %d mixed output: stdout=%q stderr=%q, want %q/%q", o.i, o.res.stdout, o.res.stderr, wantOut, wantErr)
		}
		if o.id == "" || ids[o.id] {
			t.Errorf("exec %d bad/duplicate id %q", o.i, o.id)
		}
		ids[o.id] = true
	}
	// All exec cgroups cleaned up; session usable.
	names := sandboxCgroupNames(t, sb)
	for _, n := range names {
		if strings.HasPrefix(n, "exec-") {
			t.Errorf("leftover exec cgroup %q", n)
		}
	}
	res := shExec(t, sb, "echo after-concurrent")
	requireExit(t, res, rt.ExitExited, 0)
}
