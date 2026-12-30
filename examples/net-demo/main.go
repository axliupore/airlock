// Command net-demo shows that a sandbox created with the default network
// mode ("none") has no default route, no proxy environment and cannot open a
// direct TCP connection to a public IP, while loopback still works.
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

const probeScript = `import json, os, socket

res = {}
routes = []
try:
    lines = open("/proc/net/route").read().splitlines()[1:]
    routes = [l for l in lines if l.split()[1] == "00000000"]
except Exception as exc:
    res["route_error"] = str(exc)
res["default_route_count"] = len(routes)

s = socket.socket()
s.settimeout(1.0)
try:
    s.bind(("127.0.0.1", 0))
    res["loopback_ok"] = True
except Exception:
    res["loopback_ok"] = False
finally:
    s.close()

s = socket.socket()
s.settimeout(1.0)
try:
    s.connect(("1.1.1.1", 80))
    res["public_direct_ok"] = True
except Exception as exc:
    res["public_direct_ok"] = False
    res["public_direct_error"] = type(exc).__name__
finally:
    s.close()

res["proxy_env"] = {
    k: os.environ.get(k, "")
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
}
print(json.dumps(res, sort_keys=True))
`

type summary struct {
	SandboxID string         `json:"sandbox_id"`
	Probe     map[string]any `json:"probe"`
	ExitCode  int            `json:"exit_code"`
	Stderr    string         `json:"stderr,omitempty"`
	Destroyed bool           `json:"destroyed"`
	Passed    bool           `json:"passed"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "net-demo:", err)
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

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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
			fmt.Fprintln(os.Stderr, "net-demo: destroy sandbox:", derr)
			return
		}
		destroyed = true
	}
	defer destroy()

	if err := c.WriteFile(ctx, sb.ID, "/workspace/net_probe.py", []byte(probeScript), "0644"); err != nil {
		return fmt.Errorf("write probe: %w", err)
	}
	res, err := c.Exec(ctx, sb, client.ExecOptions{
		Cmd:       []string{"python3", "/workspace/net_probe.py"},
		Cwd:       "/workspace",
		TimeoutMS: 20000,
	})
	if err != nil {
		return fmt.Errorf("exec probe: %w", err)
	}

	var probe map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &probe); err != nil {
		return fmt.Errorf("decode probe stdout %q: %w", res.Stdout, err)
	}

	destroy()

	sum := summary{
		SandboxID: sb.ID,
		Probe:     probe,
		ExitCode:  res.ExitCode,
		Stderr:    strings.TrimSpace(res.Stderr),
		Destroyed: destroyed,
	}
	sum.Passed = sum.ExitCode == 0 &&
		numField(probe, "default_route_count") == 0 &&
		boolField(probe, "loopback_ok") &&
		!boolField(probe, "public_direct_ok") &&
		proxyEnvEmpty(probe) &&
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
		return fmt.Errorf("network isolation demo did not pass all checks")
	}
	return nil
}

func numField(m map[string]any, key string) float64 {
	v, _ := m[key].(float64)
	return v
}

func boolField(m map[string]any, key string) bool {
	v, _ := m[key].(bool)
	return v
}

func proxyEnvEmpty(m map[string]any) bool {
	env, ok := m["proxy_env"].(map[string]any)
	if !ok {
		return false
	}
	for _, v := range env {
		if s, _ := v.(string); s != "" {
			return false
		}
	}
	return true
}
