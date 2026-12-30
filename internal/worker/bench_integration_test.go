//go:build integration && linux

package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	rt "github.com/axliupore/airlock/pkg/runtime"
)

var benchSilenceOnce sync.Once

func silenceBenchLogs() {
	benchSilenceOnce.Do(func() { log.SetOutput(io.Discard) })
}

func benchWaitWarmReady(b *testing.B, m *Manager, template string, want int, timeout time.Duration) {
	b.Helper()
	deadline := time.Now().Add(timeout)
	for {
		for _, st := range m.WarmStats() {
			if st.Template == template && st.Ready >= want {
				return
			}
		}
		if time.Now().After(deadline) {
			b.Fatalf("warm pool %s did not reach ready=%d: %+v", template, want, m.WarmStats())
		}
		time.Sleep(100 * time.Microsecond)
	}
}

func BenchmarkColdCreate(b *testing.B) {
	silenceBenchLogs()
	m := newTestManager(b)
	res := defaultTestRes()
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		id := fmt.Sprintf("bcold-%d-%d", os.Getpid(), i)
		b.StartTimer()
		sb, err := m.Create(ctx, rt.Spec{
			ID: id, Template: "python", Tier: rt.TierNative,
			Network: rt.NetworkSpec{Mode: rt.NetworkNone}, Resources: res,
		})
		if err != nil {
			b.Fatalf("cold Create: %v", err)
		}
		b.StopTimer()
		_ = sb.Destroy(ctx)
	}
}

func BenchmarkWarmClaim(b *testing.B) {
	silenceBenchLogs()
	m := newTestManager(b, func(c *Config) { c.WarmPool = map[string]int{"python": 1} })
	res := defaultTestRes()
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		benchWaitWarmReady(b, m, "python", 1, 10*time.Second)
		id := fmt.Sprintf("bwarm-%d-%d", os.Getpid(), i)
		b.StartTimer()
		sb, err := m.Create(ctx, rt.Spec{
			ID: id, Template: "python", Tier: rt.TierNative,
			Network: rt.NetworkSpec{Mode: rt.NetworkNone}, Resources: res,
		})
		if err != nil {
			b.Fatalf("warm Create: %v", err)
		}
		b.StopTimer()
		_ = sb.Destroy(ctx)
	}
}

func BenchmarkExecTrue(b *testing.B) {
	silenceBenchLogs()
	m := newTestManager(b)
	sb := newTestSandbox(b, m, defaultTestRes())
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ex, err := sb.Exec(ctx, rt.ExecSpec{Argv: []string{"/bin/true"}})
		if err != nil {
			b.Fatalf("Exec: %v", err)
		}
		res := collectExecRaw(ex, "", 30*time.Second)
		if res.err != nil || res.exit.Code != 0 {
			b.Fatalf("exec result=%+v err=%v", res.exit, res.err)
		}
	}
}

func BenchmarkExecPythonPrint(b *testing.B) {
	silenceBenchLogs()
	m := newTestManager(b)
	sb := newTestSandbox(b, m, defaultTestRes())
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ex, err := sb.Exec(ctx, rt.ExecSpec{Argv: []string{"python3", "-c", "print(1)"}})
		if err != nil {
			b.Fatalf("Exec: %v", err)
		}
		res := collectExecRaw(ex, "", 30*time.Second)
		if res.err != nil || res.exit.Code != 0 || res.stdout != "1\n" {
			b.Fatalf("exec result=%+v err=%v stdout=%q", res.exit, res.err, res.stdout)
		}
	}
}

func BenchmarkIdleMemory(b *testing.B) {
	silenceBenchLogs()
	m := newTestManager(b)
	sb := newTestSandbox(b, m, defaultTestRes())
	ctx := context.Background()
	// Let cgroup charge migration settle, then sample idle memory.
	time.Sleep(300 * time.Millisecond)
	var idleBytes int64
	for i := 0; i < 100; i++ {
		st, err := sb.Stats(ctx)
		if err == nil && st.MemoryCurrent > 0 {
			idleBytes = st.MemoryCurrent
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sb.Stats(ctx); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(idleBytes)/(1<<20), "idle_mb")
}

// TestWarmClaimLatencyStats measures per-claim warm latency samples and emits
// a machine-readable line consumed by benchmarks/run.sh.
func TestWarmClaimLatencyStats(t *testing.T) {
	silenceBenchLogs()
	m := newTestManager(t, func(c *Config) { c.WarmPool = map[string]int{"python": 1} })
	ctx := context.Background()
	res := defaultTestRes()
	const samples = 25
	lat := make([]time.Duration, 0, samples)
	for i := 0; i < samples; i++ {
		waitWarmReady(t, m, "python", 1, 10*time.Second)
		id := fmt.Sprintf("lat-%d-%d", os.Getpid(), i)
		start := time.Now()
		sb, err := m.Create(ctx, rt.Spec{
			ID: id, Template: "python", Tier: rt.TierNative,
			Network: rt.NetworkSpec{Mode: rt.NetworkNone}, Resources: res,
		})
		lat = append(lat, time.Since(start))
		if err != nil {
			t.Fatalf("claim %d: %v", i, err)
		}
		dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = sb.Destroy(dctx)
		cancel()
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000.0 }
	out := map[string]any{
		"samples": samples,
		"p50_ms":  ms(lat[len(lat)/2]),
		"p95_ms":  ms(lat[(len(lat)*95)/100]),
		"max_ms":  ms(lat[len(lat)-1]),
		"min_ms":  ms(lat[0]),
	}
	b, _ := json.Marshal(out)
	t.Logf("WARM_CLAIM_STATS %s", b)
}

// TestBenchMatrixExtras measures PTY exec, 1MiB file write/read, destroy
// latency, and concurrent 50-sandbox steady state. It emits BENCH_EXTRAS JSON
// consumed by benchmarks/run.sh.
func TestBenchMatrixExtras(t *testing.T) {
	m := newTestManager(t, func(c *Config) {
		c.WarmPool = nil
		c.UIDSlots = 80
	})
	ctx := context.Background()
	res := defaultTestRes()

	medianMs := func(ds []time.Duration) float64 {
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		if len(ds) == 0 {
			return 0
		}
		return float64(ds[len(ds)/2].Microseconds()) / 1000.0
	}

	// PTY exec.
	sb := newTestSandbox(t, m, res)
	var ptySamples []time.Duration
	for i := 0; i < 8; i++ {
		start := time.Now()
		ex, err := sb.Exec(ctx, rt.ExecSpec{Argv: []string{"/bin/true"}, TTY: true, Rows: 24, Cols: 80})
		if err != nil {
			t.Fatalf("pty exec: %v", err)
		}
		out := collectExecRaw(ex, "", 15*time.Second)
		if out.err != nil || out.exit.Code != 0 {
			t.Fatalf("pty exec result=%+v err=%v", out.exit, out.err)
		}
		ptySamples = append(ptySamples, time.Since(start))
	}

	// 1MiB file write/read through the file API.
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i)
	}
	var writeSamples, readSamples []time.Duration
	for i := 0; i < 5; i++ {
		start := time.Now()
		if err := sb.WriteFile(ctx, "/workspace/bench-1mb.bin", bytes.NewReader(payload), 0o644); err != nil {
			t.Fatalf("write 1MiB: %v", err)
		}
		writeSamples = append(writeSamples, time.Since(start))
		start = time.Now()
		if _, err := sb.ReadFile(ctx, "/workspace/bench-1mb.bin", io.Discard); err != nil {
			t.Fatalf("read 1MiB: %v", err)
		}
		readSamples = append(readSamples, time.Since(start))
	}

	// Destroy latency (cold create + destroy x5, report destroy only).
	var destroySamples []time.Duration
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("benchdestroy-%d-%d", os.Getpid(), i)
		sbAny, err := m.Create(ctx, rt.Spec{ID: id, Template: "python", Tier: rt.TierNative, Network: rt.NetworkSpec{Mode: rt.NetworkNone}, Resources: res})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		derr := sbAny.Destroy(dctx)
		cancel()
		if derr != nil {
			t.Fatal(derr)
		}
		destroySamples = append(destroySamples, time.Since(start))
	}

	// Concurrent N sandbox steady state (default 50).
	n := 50
	if v := os.Getenv("AIRLOCK_BENCH_CONCURRENCY"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 && parsed <= 64 {
			n = parsed
		}
	}
	concRes := rt.Resources{CPUMilli: 200, MemoryBytes: 32 << 20, PidsLimit: 32, DiskBytes: 32 << 20}
	type concSB struct {
		sb    rt.Sandbox
		start time.Duration
		end   time.Duration
	}
	var conc []*concSB
	concCreateStart := time.Now()
	createCh := make(chan *concSB, n)
	createErr := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("benchconc-%d-%d", os.Getpid(), i)
			start := time.Now()
			sbAny, err := m.Create(ctx, rt.Spec{
				ID: id, Template: "python", Tier: rt.TierNative,
				Network: rt.NetworkSpec{Mode: rt.NetworkNone}, Resources: concRes,
			})
			if err != nil {
				createErr <- fmt.Errorf("create %d: %w", i, err)
				return
			}
			createCh <- &concSB{sb: sbAny, end: time.Since(start)}
		}()
	}
	wg.Wait()
	close(createCh)
	close(createErr)
	for err := range createErr {
		t.Fatal(err)
	}
	for cs := range createCh {
		conc = append(conc, cs)
	}
	concCreateTotal := time.Since(concCreateStart)
	var createSamples []time.Duration
	for _, cs := range conc {
		createSamples = append(createSamples, cs.end)
	}
	sort.Slice(createSamples, func(i, j int) bool { return createSamples[i] < createSamples[j] })
	p50 := float64(createSamples[len(createSamples)/2].Microseconds()) / 1000.0
	p95 := float64(createSamples[(len(createSamples)*95)/100].Microseconds()) / 1000.0

	// Execute /bin/true in all N concurrently.
	concExecStart := time.Now()
	execErr := make(chan error, n)
	for _, cs := range conc {
		cs := cs
		wg.Add(1)
		go func() {
			defer wg.Done()
			ex, err := cs.sb.Exec(ctx, rt.ExecSpec{Argv: []string{"/bin/true"}})
			if err != nil {
				execErr <- err
				return
			}
			r := collectExecRaw(ex, "", 20*time.Second)
			if r.err != nil || r.exit.Code != 0 {
				execErr <- fmt.Errorf("exit=%+v err=%v", r.exit, r.err)
			}
		}()
	}
	// Start goroutines for all before wg.Wait (the loop above already started them;
	// include the start goroutines in same wg only after launching all).
	wg.Wait()
	close(execErr)
	for err := range execErr {
		t.Fatal(err)
	}
	concExecTotal := time.Since(concExecStart)

	// Destroy all concurrently.
	concDestroyStart := time.Now()
	destroyErr := make(chan error, n)
	for _, cs := range conc {
		cs := cs
		wg.Add(1)
		go func() {
			defer wg.Done()
			dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if err := cs.sb.Destroy(dctx); err != nil {
				destroyErr <- err
			}
		}()
	}
	wg.Wait()
	close(destroyErr)
	for err := range destroyErr {
		t.Fatal(err)
	}
	concDestroyTotal := time.Since(concDestroyStart)

	stats := map[string]any{
		"pty_exec_ms":       medianMs(ptySamples),
		"file_write_1mb_ms": medianMs(writeSamples),
		"file_read_1mb_ms":  medianMs(readSamples),
		"destroy_ms":        medianMs(destroySamples),
		"concurrent": map[string]any{
			"n":                n,
			"create_total_ms":  concCreateTotal.Milliseconds(),
			"create_p50_ms":    p50,
			"create_p95_ms":    p95,
			"exec_total_ms":    concExecTotal.Milliseconds(),
			"destroy_total_ms": concDestroyTotal.Milliseconds(),
		},
	}
	b, _ := json.Marshal(stats)
	t.Logf("BENCH_EXTRAS %s", b)
}
