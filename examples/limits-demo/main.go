// Command limits-demo demonstrates per-exec cgroup enforcement in a sandbox:
// memory OOM kill, exec timeout with process-group cleanup, the pids limit and
// that the session remains usable after each enforced kill.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/axliupore/airlock/pkg/client"
)

const (
	memoryLimit = 96 << 20
	pidsLimit   = 32
	diskLimit   = 64 << 20
)

type execView struct {
	ExitCode   int    `json:"exit_code"`
	Reason     string `json:"reason"`
	Signal     int    `json:"signal"`
	OOMKilled  bool   `json:"oom_killed"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMS int64  `json:"duration_ms"`
	MaxRSS     int64  `json:"maxrss_bytes"`
}

type summary struct {
	SandboxID    string   `json:"sandbox_id"`
	MemoryBytes  int64    `json:"memory_bytes"`
	PidsLimit    int64    `json:"pids_limit"`
	OOM          execView `json:"oom"`
	Timeout      execView `json:"timeout"`
	PidsLimitRun execView `json:"pids_limit_run"`
	Alive        execView `json:"alive"`
	Destroyed    bool     `json:"destroyed"`
	Passed       bool     `json:"passed"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "limits-demo:", err)
		os.Exit(1)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func view(res client.ExecResult, dur time.Duration) execView {
	return execView{
		ExitCode:   res.ExitCode,
		Reason:     res.Reason,
		Signal:     res.Signal,
		OOMKilled:  res.Usage.OOMKilled,
		Stdout:     strings.TrimSpace(res.Stdout),
		Stderr:     strings.TrimSpace(res.Stderr),
		DurationMS: dur.Milliseconds(),
		MaxRSS:     res.Usage.MaxrssBytes,
	}
}

func run() error {
	outDir := flag.String("out", "", "optional output directory for result.json")
	template := flag.String("template", "python", "sandbox template")
	flag.Parse()

	apiKey := os.Getenv("AIRLOCK_API_KEY")
	if apiKey == "" {
		return fmt.Errorf("AIRLOCK_API_KEY must be set")
	}
	c := client.New(envOr("AIRLOCK_URL", "http://127.0.0.1:8080"), apiKey)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	sb, err := c.CreateSandbox(ctx, client.CreateSandboxOptions{
		Template:   *template,
		TTLSeconds: 180,
		Resources: map[string]any{
			"cpu_milli":    1000,
			"memory_bytes": memoryLimit,
			"pids_limit":   pidsLimit,
			"disk_bytes":   diskLimit,
		},
	})
	if err != nil {
		return fmt.Errorf("create sandbox: %w", err)
	}
	destroyed := false
	destroy := func() {
		if destroyed {
			return
		}
		dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dcancel()
		if derr := c.DeleteSandbox(dctx, sb.ID); derr != nil {
			fmt.Fprintln(os.Stderr, "limits-demo: destroy sandbox:", derr)
			return
		}
		destroyed = true
	}
	defer destroy()

	start := time.Now()
	oomRes, err := c.Exec(ctx, sb, client.ExecOptions{
		Cmd:       []string{"python3", "-c", "a = bytearray(200 * 1024 * 1024); print('allocated')"},
		Cwd:       "/workspace",
		TimeoutMS: 20000,
	})
	if err != nil {
		return fmt.Errorf("exec memory probe: %w", err)
	}
	oomView := view(oomRes, time.Since(start))

	start = time.Now()
	timeoutRes, err := c.Exec(ctx, sb, client.ExecOptions{
		Cmd:       []string{"/bin/sh", "-c", "sleep 300 & exec sleep 300"},
		Cwd:       "/workspace",
		TimeoutMS: 1500,
	})
	if err != nil {
		return fmt.Errorf("exec timeout probe: %w", err)
	}
	timeoutView := view(timeoutRes, time.Since(start))

	pidsScript := `import threading, time
threads = []
try:
    for _ in range(200):
        t = threading.Thread(target=time.sleep, args=(30,), daemon=True)
        t.start()
        threads.append(t)
    print("threads-created", len(threads))
except Exception as exc:
    print("thread-limit-error", type(exc).__name__, str(exc)[:80])
    raise SystemExit(7)
`
	start = time.Now()
	pidsRes, err := c.Exec(ctx, sb, client.ExecOptions{
		Cmd:       []string{"python3", "-c", pidsScript},
		Cwd:       "/workspace",
		TimeoutMS: 15000,
	})
	if err != nil {
		return fmt.Errorf("exec pids probe: %w", err)
	}
	pidsView := view(pidsRes, time.Since(start))

	start = time.Now()
	aliveRes, err := c.Exec(ctx, sb, client.ExecOptions{
		Cmd:       []string{"python3", "-c", "print('alive')"},
		Cwd:       "/workspace",
		TimeoutMS: 15000,
	})
	if err != nil {
		return fmt.Errorf("exec alive probe: %w", err)
	}
	aliveView := view(aliveRes, time.Since(start))

	destroy()

	sum := summary{
		SandboxID:    sb.ID,
		MemoryBytes:  memoryLimit,
		PidsLimit:    pidsLimit,
		OOM:          oomView,
		Timeout:      timeoutView,
		PidsLimitRun: pidsView,
		Alive:        aliveView,
		Destroyed:    destroyed,
	}
	sum.Passed = sum.OOM.Reason == "oom" && sum.OOM.OOMKilled &&
		!strings.Contains(sum.OOM.Stdout, "allocated") &&
		sum.Timeout.Reason == "timeout" &&
		sum.Timeout.DurationMS < 10000 &&
		sum.PidsLimitRun.ExitCode != 0 &&
		strings.Contains(sum.PidsLimitRun.Stdout, "thread-limit-error") &&
		sum.Alive.ExitCode == 0 &&
		sum.Alive.Stdout == "alive" &&
		sum.Destroyed

	b, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*outDir, "result.json"), append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	if !sum.Passed {
		return fmt.Errorf("limits demo did not pass all checks")
	}
	return nil
}
