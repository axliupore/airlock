//go:build integration && linux

package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	rt "github.com/axliupore/airlock/pkg/runtime"
)

// TestForkFiveLatencyAndParallelExec measures snapshot layer install + 1->5
// parallel fork latency and verifies the five forks execute different
// parameters concurrently with independent upper layers.
func TestForkFiveLatencyAndParallelExec(t *testing.T) {
	m := newTestManager(t)
	ctx := context.Background()
	base := newTestSandbox(t, m, defaultTestRes())
	requireExit(t, shExec(t, base, "echo base-data > /workspace/seed.txt"), rt.ExitExited, 0)
	digest, _, f, cleanup, err := base.createSnapshotArchive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	// Time layer install + 5 parallel forks (what CP does for POST fork).
	start := time.Now()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if err := m.InstallSnapshotLayer(ctx, digest, f); err != nil {
		t.Fatal(err)
	}
	n := 5
	if v := os.Getenv("AIRLOCK_FORK_BENCH_COUNT"); v != "" {
		if parsed, perr := strconv.Atoi(v); perr == nil && parsed > 0 {
			n = parsed
		}
	}
	if n > 10 {
		n = 10
	}
	forks := make([]*nativeSandbox, n)
	errCh := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("forkbench-%d-%d", os.Getpid(), itStateCounter.Add(1))
			sbAny, err := m.CreateFromSnapshot(ctx, rt.Spec{
				ID: id, Template: "python", Tier: rt.TierNative,
				Network: rt.NetworkSpec{Mode: rt.NetworkNone}, Resources: defaultTestRes(),
			}, digest)
			if err != nil {
				errCh <- fmt.Errorf("fork %d: %w", i, err)
				return
			}
			forks[i] = sbAny.(*nativeSandbox)
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	forkElapsed := time.Since(start)
	for _, fsb := range forks {
		fsb := fsb
		t.Cleanup(func() {
			cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = fsb.Destroy(cctx)
		})
	}

	// Parallel different-parameter executions across the 5 forks.
	params := make([]string, n)
	for i := range params {
		params[i] = fmt.Sprintf("p%d", i+1)
	}
	execStart := time.Now()
	var execWG sync.WaitGroup
	execErrs := make(chan error, n)
	for i := 0; i < n; i++ {
		i := i
		execWG.Add(1)
		go func() {
			defer execWG.Done()
			cmd := fmt.Sprintf("cat /workspace/seed.txt; sleep 0.1; echo %s > /workspace/out-%s.txt; cat /workspace/out-%s.txt", params[i], params[i], params[i])
			res := shExec(t, forks[i], cmd)
			if res.err != nil || res.exit.Code != 0 {
				execErrs <- fmt.Errorf("fork %s exec: exit=%+v err=%v stderr=%q", params[i], res.exit, res.err, res.stderr)
				return
			}
			if !strings.Contains(res.stdout, "base-data") || !strings.Contains(res.stdout, params[i]) {
				execErrs <- fmt.Errorf("fork %s stdout=%q", params[i], res.stdout)
			}
		}()
	}
	execWG.Wait()
	close(execErrs)
	for err := range execErrs {
		t.Fatal(err)
	}
	execElapsed := time.Since(execStart)
	// Independent uppers: fork p1 must not see p2's output.
	if n >= 2 {
		if r := shExec(t, forks[0], "test -e /workspace/out-p2.txt"); r.exit.Code == 0 {
			t.Errorf("fork isolation broken: p1 sees p2 output")
		}
	}
	// All forks still see original seed content.
	for i, fsb := range forks {
		if r := shExec(t, fsb, "cat /workspace/seed.txt"); strings.TrimSpace(r.stdout) != "base-data" {
			t.Errorf("fork %d seed=%q stderr=%q", i, r.stdout, r.stderr)
		}
	}
	stats := map[string]any{
		"count": n, "install_plus_fork_ms": forkElapsed.Milliseconds(),
		"per_fork_ms":      float64(forkElapsed.Microseconds()) / 1000.0 / float64(n),
		"parallel_exec_ms": execElapsed.Milliseconds(),
	}
	b, _ := json.Marshal(stats)
	t.Logf("FORK_BENCH %s", b)
	if forkElapsed > 500*time.Millisecond {
		t.Errorf("1->%d fork latency %s exceeds 500ms target", n, forkElapsed)
	}
}
