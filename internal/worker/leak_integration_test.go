//go:build integration && linux

package worker

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/native/netns"
	rt "github.com/axliupore/airlock/pkg/runtime"
)

// TestLeak500CreateDestroy creates and destroys 500 sandboxes (proxy mode, so
// veth + nftables cleanup is exercised too) and asserts cgroups, state dirs,
// mounts, loop backing files, veth links, nftables table, goroutines and heap
// return to baseline.
func TestLeak500CreateDestroy(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not installed; cannot verify veth/nft cleanup in leak test")
	}
	iterations := 500
	if v := os.Getenv("AIRLOCK_LEAK_ITERATIONS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			iterations = n
		}
	}
	m := newTestManager(t, func(c *Config) {
		c.NetworkCIDR = "10.238.0.0/24"
		c.ProxyPort = 31995
	})
	ctx := context.Background()
	res := rt.Resources{CPUMilli: 250, MemoryBytes: 64 << 20, PidsLimit: 32, DiskBytes: 32 << 20}

	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()
	var baseMem runtime.MemStats
	runtime.ReadMemStats(&baseMem)

	start := time.Now()
	for i := 0; i < iterations; i++ {
		id := fmt.Sprintf("leak-%d-%d", os.Getpid(), i)
		sbAny, err := m.Create(ctx, rt.Spec{
			ID: id, Template: "python", Tier: rt.TierNative,
			Network:   rt.NetworkSpec{Mode: rt.NetworkProxy},
			Resources: res,
		})
		if err != nil {
			t.Fatalf("iteration %d create: %v", i, err)
		}
		sb := sbAny.(*nativeSandbox)
		ex, err := sb.Exec(ctx, rt.ExecSpec{Argv: []string{"/bin/true"}})
		if err != nil {
			t.Fatalf("iteration %d exec: %v", i, err)
		}
		r := collectExec(t, ex, "", 10*time.Second)
		if r.err != nil || r.exit.Code != 0 {
			t.Fatalf("iteration %d exec result=%+v err=%v", i, r.exit, r.err)
		}
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		derr := sb.Destroy(dctx)
		cancel()
		if derr != nil {
			t.Fatalf("iteration %d destroy: %v", i, derr)
		}
	}
	elapsed := time.Since(start)
	t.Logf("LEAK_TEST iterations=%d elapsed=%s avg=%s", iterations, elapsed, elapsed/time.Duration(iterations))

	// Explicit GC pass (as worker reconcile would do) then poll for async teardown.
	gcDeadline := time.Now().Add(10 * time.Second)
	for {
		_ = m.GC(ctx, nil)
		links, _ := netns.ListAirlockLinks()
		cgLeft := listPrefix(t, filepath.Join(m.cg.WorkerPath()), "sb-")
		dirLeft := listDir(t, filepath.Join(m.cfg.StateDir, "sandboxes"))
		if len(links) == 0 && len(cgLeft) == 0 && len(dirLeft) == 0 && !netns.NFTTableExists() {
			break
		}
		if time.Now().After(gcDeadline) {
			t.Fatalf("resources remain after %d iterations: links=%v cgroups=%v dirs=%v nft=%v", iterations, links, cgLeft, dirLeft, netns.NFTTableExists())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if mi, err := os.ReadFile("/proc/self/mountinfo"); err == nil && strings.Contains(string(mi), m.cfg.StateDir) {
		t.Errorf("mountinfo still references state dir %s", m.cfg.StateDir)
	}
	loopDeadline := time.Now().Add(5 * time.Second)
	for {
		still := ""
		matches, _ := filepath.Glob("/sys/block/loop*/loop/backing_file")
		for _, p := range matches {
			if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), m.cfg.StateDir) {
				still = strings.TrimSpace(string(b))
			}
		}
		if still == "" {
			break
		}
		if time.Now().After(loopDeadline) {
			t.Errorf("loop backing file still references state dir: %s", still)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Goroutines and heap back to baseline after GC settle.
	time.Sleep(200 * time.Millisecond)
	runtime.GC()
	var afterMem runtime.MemStats
	runtime.ReadMemStats(&afterMem)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+15 {
		t.Errorf("goroutine leak: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
	if baseMem.HeapAlloc > 0 && afterMem.HeapAlloc > baseMem.HeapAlloc+(32<<20) {
		t.Errorf("heap grew beyond tolerance: before=%d after=%d", baseMem.HeapAlloc, afterMem.HeapAlloc)
	}
	if n := m.uids.InUse(); n != 0 {
		t.Errorf("uid allocator InUse=%d after leaks test, want 0", n)
	}
}

func listPrefix(t testing.TB, dir, prefix string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			out = append(out, e.Name())
		}
	}
	return out
}

func listDir(t testing.TB, dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
