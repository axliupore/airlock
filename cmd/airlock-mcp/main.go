// Command airlock-mcp is a Model Context Protocol (MCP) stdio/SSE server that
// exposes Airlock sandbox tools to agents.
//
// Security contract: MCP exposes sandbox lifecycle/exec/file/snapshot tools
// ONLY. It deliberately does NOT expose approval listing or approval
// decision/approve tools; approvals must be performed by a human/operator
// holding an API key with approval:write scope via the CLI or REST API.
//
// Configuration: AIRLOCK_URL (default http://127.0.0.1:8080), AIRLOCK_API_KEY.
// Logs go to stderr so stdio protocol framing on stdout is never polluted.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/axliupore/airlock/pkg/client"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	transport := flag.String("transport", "stdio", "transport: stdio or sse")
	listen := flag.String("listen", "127.0.0.1:8081", "listen address for --transport sse")
	flag.Parse()
	baseURL := os.Getenv("AIRLOCK_URL")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:8080"
	}
	c := client.New(baseURL, os.Getenv("AIRLOCK_API_KEY"))
	s := buildServer(c)
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	switch *transport {
	case "stdio":
		if err := server.ServeStdio(s); err != nil {
			logger.Error("airlock-mcp: stdio server failed", "error", err)
			os.Exit(1)
		}
	case "sse":
		sse := server.NewSSEServer(s, server.WithBaseURL("http://"+*listen))
		logger.Info("airlock-mcp: SSE listening", "addr", *listen)
		if err := sse.Start(*listen); err != nil {
			logger.Error("airlock-mcp: SSE server failed", "error", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "airlock-mcp: --transport must be stdio or sse")
		os.Exit(2)
	}
}

func buildServer(c *client.Client) *server.MCPServer {
	s := server.NewMCPServer("airlock-mcp", "0.1.0",
		server.WithToolCapabilities(false),
		server.WithLogging(),
	)
	s.AddTool(mcp.NewTool("sandbox_create",
		mcp.WithDescription("Create an isolated Airlock sandbox. Returns sandbox id, exec_url and short-lived sandbox_token."),
		mcp.WithString("template", mcp.Required(), mcp.Description("Template name, e.g. python")),
		mcp.WithNumber("ttl_seconds", mcp.Description("Sandbox TTL in seconds")),
		mcp.WithString("workdir", mcp.Description("Working directory inside the sandbox")),
		mcp.WithObject("env", mcp.Description("Environment variables")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		opts := client.CreateSandboxOptions{Template: argString(req, "template")}
		if v, ok := argInt(req, "ttl_seconds"); ok {
			opts.TTLSeconds = v
		}
		opts.Workdir = argString(req, "workdir")
		opts.Env = argStringMap(req, "env")
		if opts.Template == "" {
			return toolError("template is required"), nil
		}
		ctx, cancel := withTimeout(ctx, 2*time.Minute)
		defer cancel()
		sb, err := c.CreateSandbox(ctx, opts)
		if err != nil {
			return toolErrorFromErr(err), nil
		}
		return toolJSON(map[string]any{
			"id": sb.ID, "state": sb.State, "exec_url": sb.ExecURL,
			"sandbox_token": sb.SandboxToken, "expires_at": sb.ExpiresAt,
			"worker_id": sb.WorkerID, "template": sb.Template,
		}), nil
	})

	s.AddTool(mcp.NewTool("sandbox_exec",
		mcp.WithDescription("Execute a command in a sandbox and wait for exit. If the guardrail requires approval, returns an error with code approval_required and approval_id; a human must approve via CLI/API, then retry the exact same request."),
		mcp.WithString("sandbox_id", mcp.Required(), mcp.Description("Sandbox id")),
		mcp.WithArray("cmd", mcp.Required(), mcp.Description("Command argv array, e.g. [\"python3\",\"main.py\"]")),
		mcp.WithString("cwd", mcp.Description("Working directory inside the sandbox")),
		mcp.WithObject("env", mcp.Description("Environment variables for this exec")),
		mcp.WithNumber("timeout_ms", mcp.Description("Exec timeout in milliseconds")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id := argString(req, "sandbox_id")
		cmd, err := argCmd(req, "cmd")
		if err != nil {
			return toolError(err.Error()), nil
		}
		if id == "" || len(cmd) == 0 {
			return toolError("sandbox_id and cmd are required"), nil
		}
		ctx, cancel := withTimeout(ctx, 5*time.Minute)
		defer cancel()
		sb, err := c.GetSandbox(ctx, id)
		if err != nil {
			return toolErrorFromErr(err), nil
		}
		if sb.ExecURL == "" || sb.SandboxToken == "" {
			renewed, rerr := c.RenewToken(ctx, id)
			if rerr != nil {
				return toolErrorFromErr(rerr), nil
			}
			sb.ExecURL, sb.SandboxToken = renewed.ExecURL, renewed.SandboxToken
		}
		opts := client.ExecOptions{Cmd: cmd, Cwd: argString(req, "cwd"), Env: argStringMap(req, "env")}
		if v, ok := argInt(req, "timeout_ms"); ok {
			opts.TimeoutMS = v
		}
		res, err := c.Exec(ctx, sb, opts)
		if err != nil {
			if ae, ok := client.IsApprovalRequired(err); ok {
				return toolErrorJSON(map[string]any{
					"error": "approval_required", "code": "approval_required",
					"approval_id": ae.ApprovalID, "message": ae.Message,
					"hint": "A human with approval:write scope must approve via: airlock approvals approve " + ae.ApprovalID + " --note \"...\"; then retry the identical command/cwd/env.",
				}), nil
			}
			return toolErrorFromErr(err), nil
		}
		return toolJSON(map[string]any{
			"sandbox_id": id, "exit_code": res.ExitCode, "reason": res.Reason,
			"signal": res.Signal, "stdout": res.Stdout, "stderr": res.Stderr, "usage": res.Usage,
		}), nil
	})

	s.AddTool(mcp.NewTool("sandbox_write_file",
		mcp.WithDescription("Write a file inside a sandbox (overwrites existing file)."),
		mcp.WithString("sandbox_id", mcp.Required(), mcp.Description("Sandbox id")),
		mcp.WithString("path", mcp.Required(), mcp.Description("Path inside the sandbox, e.g. /workspace/data.csv")),
		mcp.WithString("content", mcp.Required(), mcp.Description("File content; text by default or base64 when encoding=base64")),
		mcp.WithString("encoding", mcp.Description("utf8 (default) or base64")),
		mcp.WithString("mode", mcp.Description("Octal file mode, e.g. 0644")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, p := argString(req, "sandbox_id"), argString(req, "path")
		if id == "" || p == "" {
			return toolError("sandbox_id and path are required"), nil
		}
		content := argString(req, "content")
		data := []byte(content)
		if strings.EqualFold(argString(req, "encoding"), "base64") {
			decoded, err := base64.StdEncoding.DecodeString(content)
			if err != nil {
				return toolError("invalid base64 content: " + err.Error()), nil
			}
			data = decoded
		}
		ctx, cancel := withTimeout(ctx, 2*time.Minute)
		defer cancel()
		if err := c.WriteFile(ctx, id, p, data, argString(req, "mode")); err != nil {
			return toolErrorFromErr(err), nil
		}
		return toolJSON(map[string]any{"ok": true, "sandbox_id": id, "path": p, "bytes": len(data)}), nil
	})

	s.AddTool(mcp.NewTool("sandbox_read_file",
		mcp.WithDescription("Read a file from a sandbox. Returns text by default or base64 when encoding=base64."),
		mcp.WithString("sandbox_id", mcp.Required(), mcp.Description("Sandbox id")),
		mcp.WithString("path", mcp.Required(), mcp.Description("Path inside the sandbox")),
		mcp.WithString("encoding", mcp.Description("utf8 (default) or base64 (for binary files such as PNG)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, p := argString(req, "sandbox_id"), argString(req, "path")
		if id == "" || p == "" {
			return toolError("sandbox_id and path are required"), nil
		}
		ctx, cancel := withTimeout(ctx, 2*time.Minute)
		defer cancel()
		data, err := c.ReadFile(ctx, id, p)
		if err != nil {
			return toolErrorFromErr(err), nil
		}
		enc := strings.ToLower(argString(req, "encoding"))
		if enc == "" {
			enc = "utf8"
		}
		out := map[string]any{"sandbox_id": id, "path": p, "encoding": enc, "size_bytes": len(data)}
		if enc == "base64" {
			out["content"] = base64.StdEncoding.EncodeToString(data)
		} else {
			out["content"] = string(data)
		}
		return toolJSON(out), nil
	})

	s.AddTool(mcp.NewTool("sandbox_list_files",
		mcp.WithDescription("List directory entries inside a sandbox."),
		mcp.WithString("sandbox_id", mcp.Required(), mcp.Description("Sandbox id")),
		mcp.WithString("path", mcp.Description("Directory path (default .)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id := argString(req, "sandbox_id")
		if id == "" {
			return toolError("sandbox_id is required"), nil
		}
		p := argString(req, "path")
		if p == "" {
			p = "."
		}
		ctx, cancel := withTimeout(ctx, 30*time.Second)
		defer cancel()
		entries, err := c.ListFiles(ctx, id, p)
		if err != nil {
			return toolErrorFromErr(err), nil
		}
		return toolJSON(map[string]any{"sandbox_id": id, "path": p, "entries": entries}), nil
	})

	s.AddTool(mcp.NewTool("sandbox_snapshot",
		mcp.WithDescription("Create a filesystem snapshot of a sandbox."),
		mcp.WithString("sandbox_id", mcp.Required(), mcp.Description("Sandbox id")),
		mcp.WithString("name", mcp.Description("Optional snapshot name")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id := argString(req, "sandbox_id")
		if id == "" {
			return toolError("sandbox_id is required"), nil
		}
		ctx, cancel := withTimeout(ctx, 3*time.Minute)
		defer cancel()
		snap, err := c.CreateSnapshot(ctx, id, argString(req, "name"))
		if err != nil {
			return toolErrorFromErr(err), nil
		}
		return toolJSON(map[string]any{"snapshot_id": snap.ID, "snapshot": snap}), nil
	})

	s.AddTool(mcp.NewTool("sandbox_fork",
		mcp.WithDescription("Fork one or more new sandboxes from a snapshot."),
		mcp.WithString("snapshot_id", mcp.Required(), mcp.Description("Snapshot id")),
		mcp.WithNumber("count", mcp.Description("Number of sandboxes to fork (default 1)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id := argString(req, "snapshot_id")
		if id == "" {
			return toolError("snapshot_id is required"), nil
		}
		count := 1
		if v, ok := argInt(req, "count"); ok && v > 0 {
			count = int(v)
		}
		ctx, cancel := withTimeout(ctx, 3*time.Minute)
		defer cancel()
		sandboxes, err := c.ForkSnapshot(ctx, id, count)
		if err != nil {
			return toolErrorFromErr(err), nil
		}
		return toolJSON(map[string]any{"snapshot_id": id, "sandboxes": sandboxes}), nil
	})

	s.AddTool(mcp.NewTool("sandbox_destroy",
		mcp.WithDescription("Destroy a sandbox (idempotent)."),
		mcp.WithString("sandbox_id", mcp.Required(), mcp.Description("Sandbox id")),
		mcp.WithBoolean("force", mcp.Description("Force destroy even if worker is unreachable")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id := argString(req, "sandbox_id")
		if id == "" {
			return toolError("sandbox_id is required"), nil
		}
		ctx, cancel := withTimeout(ctx, 2*time.Minute)
		defer cancel()
		if err := c.DeleteSandbox(ctx, id); err != nil {
			return toolErrorFromErr(err), nil
		}
		return toolJSON(map[string]any{"ok": true, "sandbox_id": id}), nil
	})
	return s
}

func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < d {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}

func toolJSON(v any) *mcp.CallToolResult {
	b, _ := json.Marshal(v)
	return mcp.NewToolResultText(string(b))
}

func toolError(msg string) *mcp.CallToolResult {
	return mcp.NewToolResultError(msg)
}

func toolErrorJSON(v map[string]any) *mcp.CallToolResult {
	b, _ := json.Marshal(v)
	return mcp.NewToolResultError(string(b))
}

func toolErrorFromErr(err error) *mcp.CallToolResult {
	if ae, ok := err.(*client.APIError); ok {
		b, _ := json.Marshal(map[string]any{"error": ae.Code, "code": ae.Code, "message": ae.Message, "http_status": ae.Status})
		return mcp.NewToolResultError(string(b))
	}
	return mcp.NewToolResultError(err.Error())
}

func argString(req mcp.CallToolRequest, key string) string {
	v, ok := req.Params.Arguments[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func argInt(req mcp.CallToolRequest, key string) (int64, bool) {
	v, ok := req.Params.Arguments[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		x, err := n.Int64()
		return x, err == nil
	case string:
		var x int64
		if _, err := fmt.Sscan(n, &x); err == nil {
			return x, true
		}
	}
	return 0, false
}

func argBool(req mcp.CallToolRequest, key string) bool {
	v, ok := req.Params.Arguments[key]
	if !ok || v == nil {
		return false
	}
	b, _ := v.(bool)
	return b
}

func argStringMap(req mcp.CallToolRequest, key string) map[string]string {
	v, ok := req.Params.Arguments[key]
	if !ok || v == nil {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		if s, ok := val.(string); ok {
			out[k] = s
		} else {
			out[k] = fmt.Sprint(val)
		}
	}
	return out
}

func argCmd(req mcp.CallToolRequest, key string) ([]string, error) {
	v, ok := req.Params.Arguments[key]
	if !ok || v == nil {
		return nil, fmt.Errorf("cmd is required")
	}
	switch c := v.(type) {
	case string:
		// Convenience for MCP clients that send a single shell string.
		return []string{"/bin/sh", "-c", c}, nil
	case []any:
		out := make([]string, 0, len(c))
		for _, item := range c {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("cmd array must contain only strings")
			}
			out = append(out, s)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("cmd must not be empty")
		}
		return out, nil
	case []string:
		if len(c) == 0 {
			return nil, fmt.Errorf("cmd must not be empty")
		}
		return c, nil
	default:
		return nil, fmt.Errorf("cmd must be an array of strings")
	}
}

var _ = base64.StdEncoding
