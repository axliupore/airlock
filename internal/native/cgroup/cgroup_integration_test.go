//go:build integration && linux

package cgroup

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func requireCgroupV2(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("cgroup integration test requires root")
	}
	b, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		t.Skipf("cgroup v2 not available at /sys/fs/cgroup: %v", err)
	}
	ctrls := string(b)
	for _, want := range []string{"memory", "cpu", "pids"} {
		if !strings.Contains(ctrls, want) {
			t.Skipf("cgroup v2 controller %q missing (have: %s)", want, strings.TrimSpace(ctrls))
		}
	}
}

func newTestCgroupManager(t *testing.T) *Manager {
	t.Helper()
	requireCgroupV2(t)
	root := fmt.Sprintf("/sys/fs/cgroup/airlock-it-%d.slice", os.Getpid())
	m, err := NewManager(root, fmt.Sprintf("worker-%d-%d", os.Getpid(), time.Now().UnixNano()%100000))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.EnsureWorker(); err != nil {
		t.Skipf("cannot prepare cgroup hierarchy (need privileged root): %v", err)
	}
	t.Cleanup(func() {
		_ = os.Remove(m.WorkerPath())
		_ = os.Remove(root)
	})
	return m
}

func readTrim(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.TrimSpace(string(b))
}

func TestCgroupSessionLimitsStatsAndExecIsolation(t *testing.T) {
	m := newTestCgroupManager(t)
	ctx := context.Background()
	res := Resources{CPUMilli: 500, MemoryBytes: 64 << 20, PidsLimit: 32}
	sess, err := m.CreateSession("s1", res)
	if err != nil {
		t.Fatal(err)
	}
	if got := readTrim(t, filepath.Join(sess.Path, "memory.max")); got != strconv.FormatInt(64<<20, 10) {
		t.Errorf("memory.max=%q", got)
	}
	if got := readTrim(t, filepath.Join(sess.Path, "memory.swap.max")); got != "0" {
		t.Errorf("memory.swap.max=%q, want 0", got)
	}
	if got := readTrim(t, filepath.Join(sess.Path, "cpu.max")); got != "50000 100000" {
		t.Errorf("cpu.max=%q, want 50000 100000", got)
	}
	if got := readTrim(t, filepath.Join(sess.Path, "pids.max")); got != "32" {
		t.Errorf("pids.max=%q", got)
	}
	// Parent sb-<id> must not hold processes: controller enabling relies on it.
	if pids, err := readPids(filepath.Join(sess.Path, "cgroup.procs")); err != nil || len(pids) != 0 {
		t.Errorf("session parent cgroup.procs=%v err=%v, want empty", pids, err)
	}
	if _, err := os.Stat(sess.InitPath); err != nil {
		t.Errorf("init cgroup missing: %v", err)
	}

	eg, err := sess.CreateExec("ex1")
	if err != nil {
		t.Fatal(err)
	}
	execMax := readTrim(t, filepath.Join(eg.Path, "memory.max"))
	n, err := strconv.ParseInt(execMax, 10, 64)
	if err != nil || n <= 0 || n >= res.MemoryBytes {
		t.Errorf("exec memory.max=%q, want 0 < limit < %d", execMax, res.MemoryBytes)
	}
	wantExec := int64((64 << 20) - (16 << 20)) // min(90%, minus 16MiB) = 48MiB
	if n != wantExec {
		t.Errorf("exec memory.max=%d, want %d", n, wantExec)
	}
	if got := readTrim(t, filepath.Join(eg.Path, "memory.oom.group")); got != "1" {
		t.Errorf("memory.oom.group=%q, want 1", got)
	}
	// session pids 32 -> reserve min(16, 32/2) = 16 -> exec limit 16
	if got := readTrim(t, filepath.Join(eg.Path, "pids.max")); got != "16" {
		t.Errorf("exec pids.max=%q, want 16", got)
	}
	if eg.PidsLimit <= 0 || eg.PidsLimit >= res.PidsLimit {
		t.Errorf("exec PidsLimit=%d, want 0 < limit < %d", eg.PidsLimit, res.PidsLimit)
	}

	// Stats are readable even when empty.
	st, err := sess.Stats()
	if err != nil {
		t.Fatalf("session Stats: %v", err)
	}
	if st.MemoryCurrent < 0 || st.CPUUsec < 0 {
		t.Errorf("unexpected stats: %+v", st)
	}
	if _, err := eg.Stats(); err != nil {
		t.Errorf("exec Stats: %v", err)
	}
	if _, err := eg.Events(); err != nil {
		t.Errorf("exec Events: %v", err)
	}

	// Invalid ids are rejected (cgroup path injection guard).
	if _, err := sess.CreateExec("../evil"); err == nil {
		t.Error("invalid exec id should be rejected")
	}
	if _, err := m.CreateSession("bad/id", res); err == nil {
		t.Error("invalid sandbox id should be rejected")
	}

	// UpdateResources rewrites limits.
	r2 := res
	r2.MemoryBytes = 96 << 20
	if err := sess.UpdateResources(r2); err != nil {
		t.Fatal(err)
	}
	if got := readTrim(t, filepath.Join(sess.Path, "memory.max")); got != strconv.FormatInt(96<<20, 10) {
		t.Errorf("memory.max after update=%q", got)
	}

	// Empty exec cgroup removal.
	if err := eg.KillAndRemove(ctx); err != nil {
		t.Fatalf("KillAndRemove empty exec: %v", err)
	}
	if _, err := os.Stat(eg.Path); !os.IsNotExist(err) {
		t.Errorf("exec cgroup still exists: %v", err)
	}

	// Destroy removes init/ and sb-<id>.
	if err := sess.Destroy(ctx); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := os.Stat(sess.Path); !os.IsNotExist(err) {
		t.Errorf("session cgroup still exists: %v", err)
	}
}

func scanProcCmdline(marker string) []int {
	var found []int
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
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

func waitForProcMarker(t *testing.T, marker string, want bool, timeout time.Duration) []int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		found := scanProcCmdline(marker)
		if (len(found) > 0) == want {
			return found
		}
		if time.Now().After(deadline) {
			t.Fatalf("marker %q present=%v, want present=%v (pids=%v)", marker, len(found) > 0, want, found)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestCgroupKillEscapedSetsidAndFreeze(t *testing.T) {
	m := newTestCgroupManager(t)
	ctx := context.Background()
	sess, err := m.CreateSession("kill1", Resources{CPUMilli: 1000, MemoryBytes: 128 << 20, PidsLimit: 64})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Destroy(context.Background())
	eg, err := sess.CreateExec("escape")
	if err != nil {
		t.Fatal(err)
	}

	marker := fmt.Sprintf("airlock_escape_marker_%d", os.Getpid())
	// The grandchild calls setsid, leaving the process group; cgroup.kill must
	// still reach it.
	// The escaped shell keeps the marker in its argv (the trailing ":" prevents
	// dash from exec-optimising the last command away) while its child sleeps.
	// Brief delay gives the test time to move the root shell into the exec
	// cgroup before it forks the escaped child (the real engine uses a gate
	// pipe before __exec can fork anything).
	script := fmt.Sprintf(`sleep 0.15; setsid sh -c 'sleep 1000; :' %s </dev/null >/dev/null 2>&1 & echo started; exec sleep 1000`, marker)
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := eg.AddProc(cmd.Process.Pid); err != nil {
		t.Fatalf("AddProc: %v", err)
	}
	// Wait until the root shell has been replaced by sleep (so it no longer
	// carries the marker) and the escaped setsid grandchild shows the marker.
	deadline := time.Now().Add(3 * time.Second)
	var st Stats
	for {
		escaped := 0
		for _, pid := range scanProcCmdline(marker) {
			if pid != cmd.Process.Pid {
				escaped++
			}
		}
		st, err = eg.Stats()
		if err != nil {
			t.Fatal(err)
		}
		if escaped > 0 && st.PidsCurrent >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("escaped setsid process not visible: escaped=%d pids=%d found=%v", escaped, st.PidsCurrent, scanProcCmdline(marker))
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Freeze/unfreeze round-trip.
	if err := sess.Freeze(true); err != nil {
		t.Fatalf("Freeze(true): %v", err)
	}
	if err := sess.Freeze(false); err != nil {
		t.Fatalf("Freeze(false): %v", err)
	}

	// cgroup.kill kills root + setsid descendants.
	if err := eg.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if err := WaitEmpty(ctx, eg.Path); err != nil {
		t.Fatalf("WaitEmpty: %v", err)
	}
	waitForProcMarker(t, marker, false, 3*time.Second)
	if err := eg.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Stat(eg.Path); !os.IsNotExist(err) {
		t.Errorf("exec cgroup still exists after removal: %v", err)
	}
	_ = cmd.Wait()
}
