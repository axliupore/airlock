// Command sdk-tour walks through the public Go SDK against a running Airlock
// control plane: create a sandbox, write files, exec Python, read the result,
// list files, renew the sandbox token and clean up.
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

const tourScript = `import csv, json

rows = list(csv.DictReader(open("/workspace/input.csv")))
values = [float(r["value"]) for r in rows]
result = {"rows": len(rows), "total": sum(values), "mean": sum(values) / len(values)}
with open("/workspace/result.json", "w") as f:
    json.dump(result, f, sort_keys=True)
with open("/workspace/note.txt", "w") as f:
    f.write("hello from the Go SDK tour\n")
print("tour-ok " + json.dumps(result, sort_keys=True))
`

type execView struct {
	ExitCode int    `json:"exit_code"`
	Reason   string `json:"reason"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

type summary struct {
	SandboxID string         `json:"sandbox_id"`
	Template  string         `json:"template"`
	Exec      execView       `json:"exec"`
	Usage     any            `json:"usage"`
	Result    map[string]any `json:"result"`
	Files     []string       `json:"files"`
	Renewed   execView       `json:"renewed_token_exec"`
	Destroyed bool           `json:"destroyed"`
	Passed    bool           `json:"passed"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sdk-tour:", err)
		os.Exit(1)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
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
			fmt.Fprintln(os.Stderr, "sdk-tour: destroy sandbox:", derr)
			return
		}
		destroyed = true
		fmt.Fprintln(os.Stderr, "sdk-tour: sandbox destroyed", sb.ID)
	}
	defer destroy()

	if err := c.WriteFile(ctx, sb.ID, "/workspace/input.csv",
		[]byte("name,value\nalpha,10\nbeta,20\ngamma,30\n"), "0644"); err != nil {
		return fmt.Errorf("write input.csv: %w", err)
	}
	if err := c.WriteFile(ctx, sb.ID, "/workspace/tour.py", []byte(tourScript), "0755"); err != nil {
		return fmt.Errorf("write tour.py: %w", err)
	}

	res, err := c.Exec(ctx, sb, client.ExecOptions{
		Cmd:       []string{"python3", "/workspace/tour.py"},
		Cwd:       "/workspace",
		TimeoutMS: 30000,
	})
	if err != nil {
		return fmt.Errorf("exec tour.py: %w", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "tour-ok") {
		return fmt.Errorf("tour.py failed: exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}

	resultBytes, err := c.ReadFile(ctx, sb.ID, "/workspace/result.json")
	if err != nil {
		return fmt.Errorf("read result.json: %w", err)
	}
	var result map[string]any
	if err := json.Unmarshal(resultBytes, &result); err != nil {
		return fmt.Errorf("decode result.json: %w", err)
	}

	entries, err := c.ListFiles(ctx, sb.ID, "/workspace")
	if err != nil {
		return fmt.Errorf("list /workspace: %w", err)
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		files = append(files, e.Name)
	}

	renewed, err := c.RenewToken(ctx, sb.ID)
	if err != nil {
		return fmt.Errorf("renew sandbox token: %w", err)
	}
	sb.SandboxToken = renewed.SandboxToken
	renewedRes, err := c.Exec(ctx, sb, client.ExecOptions{
		Cmd:       []string{"python3", "-c", "print('renewed-token-ok')"},
		Cwd:       "/workspace",
		TimeoutMS: 15000,
	})
	if err != nil {
		return fmt.Errorf("exec with renewed token: %w", err)
	}

	destroy()

	sum := summary{
		SandboxID: sb.ID,
		Template:  *template,
		Exec: execView{
			ExitCode: res.ExitCode,
			Reason:   res.Reason,
			Stdout:   strings.TrimSpace(res.Stdout),
			Stderr:   strings.TrimSpace(res.Stderr),
		},
		Usage:     res.Usage,
		Result:    result,
		Files:     files,
		Renewed:   execView{ExitCode: renewedRes.ExitCode, Reason: renewedRes.Reason, Stdout: strings.TrimSpace(renewedRes.Stdout), Stderr: strings.TrimSpace(renewedRes.Stderr)},
		Destroyed: destroyed,
	}
	sum.Passed = sum.Exec.ExitCode == 0 &&
		sum.Renewed.ExitCode == 0 &&
		strings.Contains(sum.Renewed.Stdout, "renewed-token-ok") &&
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
		return fmt.Errorf("SDK tour did not pass all checks")
	}
	return nil
}
