package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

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

type mcpClient struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	msgs   chan map[string]any
	errCh  chan error
	nextID int
	stderr *syncBuffer
}

func startMCP(ctx context.Context, bin, baseURL, apiKey string) (*mcpClient, error) {
	if _, err := os.Stat(bin); err != nil {
		return nil, fmt.Errorf("mcp binary %q not found (run make build or pass -mcp-bin): %w", bin, err)
	}
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(os.Environ(), "AIRLOCK_URL="+baseURL, "AIRLOCK_API_KEY="+apiKey)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := &syncBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &mcpClient{
		cmd:    cmd,
		stdin:  stdin,
		msgs:   make(chan map[string]any, 64),
		errCh:  make(chan error, 1),
		stderr: stderr,
	}
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				continue
			}
			c.msgs <- m
		}
		if err := sc.Err(); err != nil {
			c.errCh <- err
		} else {
			c.errCh <- io.EOF
		}
	}()
	return c, nil
}

func (c *mcpClient) send(obj map[string]any) error {
	b, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	_, err = c.stdin.Write(append(b, '\n'))
	return err
}

func (c *mcpClient) notify(method string, params any) error {
	obj := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		obj["params"] = params
	}
	return c.send(obj)
}

func (c *mcpClient) request(method string, params any, timeout time.Duration) (map[string]any, error) {
	id := c.nextID
	c.nextID++
	obj := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		obj["params"] = params
	}
	if err := c.send(obj); err != nil {
		return nil, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case m := <-c.msgs:
			fid, ok := m["id"].(float64)
			if !ok || int(fid) != id {
				continue
			}
			if e, ok := m["error"]; ok && e != nil {
				return nil, fmt.Errorf("%s error: %v", method, e)
			}
			res, _ := m["result"].(map[string]any)
			return res, nil
		case err := <-c.errCh:
			return nil, fmt.Errorf("mcp stdout closed: %w (stderr: %s)", err, truncate(c.stderr.String(), 200))
		case <-timer.C:
			return nil, fmt.Errorf("%s timed out after %s (stderr: %s)", method, timeout, truncate(c.stderr.String(), 200))
		}
	}
}

func (c *mcpClient) callTool(name string, args map[string]any, timeout time.Duration) (out map[string]any, isErr bool, text string, err error) {
	res, err := c.request("tools/call", map[string]any{"name": name, "arguments": args}, timeout)
	if err != nil {
		return nil, false, "", err
	}
	isErr, _ = res["isError"].(bool)
	var sb strings.Builder
	for _, item := range asSlice(res["content"]) {
		m := asMap(item)
		if s, ok := m["text"].(string); ok {
			sb.WriteString(s)
		}
	}
	text = sb.String()
	out = map[string]any{}
	_ = json.Unmarshal([]byte(text), &out)
	return out, isErr, text, nil
}

func (c *mcpClient) close() {
	_ = c.stdin.Close()
	done := make(chan struct{})
	go func() {
		_ = c.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = c.cmd.Process.Kill()
		<-done
	}
}

func scenMCPStdio(ctx context.Context, a *Agent) error {
	mc, err := startMCP(ctx, a.cfg.MCPBin, a.cfg.BaseURL, a.cfg.APIKey)
	if err != nil {
		return err
	}
	defer mc.close()

	initRes, err := mc.request("initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "airlock-e2e-agent", "version": "0.1.0"},
	}, 15*time.Second)
	a.Check("MCP initialize handshake", err == nil && initRes != nil, "err=%v", err)
	if err := mc.notify("notifications/initialized", nil); err != nil {
		return err
	}

	listed, err := mc.request("tools/list", nil, 15*time.Second)
	if err != nil {
		return fmt.Errorf("tools/list: %w", err)
	}
	var names []string
	for _, t := range asSlice(listed["tools"]) {
		names = append(names, asString(asMap(t)["name"]))
	}
	sort.Strings(names)
	expected := []string{
		"sandbox_create", "sandbox_destroy", "sandbox_exec", "sandbox_fork",
		"sandbox_list_files", "sandbox_read_file", "sandbox_snapshot", "sandbox_write_file",
	}
	sort.Strings(expected)
	hasApproval := false
	for _, n := range names {
		if strings.Contains(n, "approv") || strings.Contains(n, "decide") {
			hasApproval = true
		}
	}
	a.Check("MCP exposes exactly the 8 sandbox tools", strings.Join(names, ",") == strings.Join(expected, ","), "tools=%v", names)
	a.Check("MCP does not expose approval tools", !hasApproval, "tools=%v", names)

	created, isErr, text, err := mc.callTool("sandbox_create", map[string]any{"template": a.cfg.Template, "ttl_seconds": 180}, 60*time.Second)
	if err != nil {
		return fmt.Errorf("mcp sandbox_create: %w", err)
	}
	id := asString(created["id"])
	a.trackSandbox(a.cli, id)
	a.Check("MCP sandbox_create returns ready sandbox", !isErr && id != "" && asString(created["state"]) == "ready", "isError=%v text=%s", isErr, truncate(text, 160))

	hello := `from pathlib import Path
Path("/workspace/mcp-out.txt").write_text("written via airlock-mcp\n")
print("mcp-e2e-ok " + Path("/workspace/mcp-out.txt").read_text().strip())
`
	written, isErr, text, err := mc.callTool("sandbox_write_file", map[string]any{
		"sandbox_id": id, "path": "/workspace/hello.py", "content": hello, "mode": "0644",
	}, 30*time.Second)
	a.Check("MCP sandbox_write_file succeeds", err == nil && !isErr && written["ok"] == true, "err=%v isError=%v text=%s", err, isErr, truncate(text, 160))

	executed, isErr, text, err := mc.callTool("sandbox_exec", map[string]any{
		"sandbox_id": id, "cmd": []string{"python3", "/workspace/hello.py"}, "cwd": "/workspace", "timeout_ms": 30000,
	}, 60*time.Second)
	a.Check("MCP sandbox_exec runs command", err == nil && !isErr && executed["exit_code"] == float64(0) && strings.Contains(asString(executed["stdout"]), "mcp-e2e-ok"), "err=%v isErr=%v text=%s", err, isErr, truncate(text, 200))

	read, isErr, text, err := mc.callTool("sandbox_read_file", map[string]any{"sandbox_id": id, "path": "/workspace/mcp-out.txt"}, 30*time.Second)
	a.Check("MCP sandbox_read_file returns content", err == nil && !isErr && strings.TrimSpace(asString(read["content"])) == "written via airlock-mcp", "err=%v isErr=%v text=%s", err, isErr, truncate(text, 160))

	entries, isErr, text, err := mc.callTool("sandbox_list_files", map[string]any{"sandbox_id": id, "path": "/workspace"}, 30*time.Second)
	files := map[string]bool{}
	for _, e := range asSlice(entries["entries"]) {
		files[asString(asMap(e)["name"])] = true
	}
	a.Check("MCP sandbox_list_files lists written files", err == nil && !isErr && files["hello.py"] && files["mcp-out.txt"], "err=%v isErr=%v files=%v", err, isErr, files)

	_, deniedErr, deniedText, derr := mc.callTool("sandbox_exec", map[string]any{
		"sandbox_id": id, "cmd": []string{"curl", "http://169.254.169.254/latest/meta-data/"}, "timeout_ms": 10000,
	}, 30*time.Second)
	a.Check("MCP sandbox_exec enforces guardrail deny", derr == nil && deniedErr && strings.Contains(deniedText, "guardrail_denied"), "err=%v isError=%v text=%s", derr, deniedErr, truncate(deniedText, 200))

	snapped, isErr, text, err := mc.callTool("sandbox_snapshot", map[string]any{"sandbox_id": id, "name": "mcp-snap"}, 60*time.Second)
	snapID := asString(snapped["snapshot_id"])
	a.Check("MCP sandbox_snapshot creates snapshot", err == nil && !isErr && snapID != "", "err=%v isErr=%v text=%s", err, isErr, truncate(text, 160))

	forked, isErr, text, err := mc.callTool("sandbox_fork", map[string]any{"snapshot_id": snapID, "count": 1}, 60*time.Second)
	var forkIDs []string
	for _, s := range asSlice(forked["sandboxes"]) {
		if fid := asString(asMap(s)["id"]); fid != "" {
			forkIDs = append(forkIDs, fid)
			a.trackSandbox(a.cli, fid)
		}
	}
	a.Check("MCP sandbox_fork creates one fork", err == nil && !isErr && len(forkIDs) == 1, "err=%v isErr=%v text=%s", err, isErr, truncate(text, 160))

	if len(forkIDs) == 1 {
		destroyed, isErr, text, err := mc.callTool("sandbox_destroy", map[string]any{"sandbox_id": forkIDs[0]}, 30*time.Second)
		a.Check("MCP sandbox_destroy removes fork", err == nil && !isErr && destroyed["ok"] == true, "err=%v isErr=%v text=%s", err, isErr, truncate(text, 160))
	}
	destroyed, isErr, text, err := mc.callTool("sandbox_destroy", map[string]any{"sandbox_id": id}, 30*time.Second)
	a.Check("MCP sandbox_destroy removes sandbox", err == nil && !isErr && destroyed["ok"] == true, "err=%v isErr=%v text=%s", err, isErr, truncate(text, 160))

	if snapID != "" {
		_ = a.cli.DeleteSnapshot(ctx, snapID, true)
	}
	return nil
}
