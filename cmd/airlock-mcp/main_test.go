package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/axliupore/airlock/pkg/client"
)

func TestMCPToolsListHasEightToolsAndNoApprovals(t *testing.T) {
	s := buildServer(client.New("http://127.0.0.1:1", "ak_test"))
	// tools/list via the real MCP server message handler.
	req := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
	raw, _ := json.Marshal(req)
	resp := s.HandleMessage(context.Background(), raw)
	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatalf("decode tools/list %s: %v", b, err)
	}
	var names []string
	for _, tool := range env.Result.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	want := []string{
		"sandbox_create", "sandbox_destroy", "sandbox_exec", "sandbox_fork",
		"sandbox_list_files", "sandbox_read_file", "sandbox_snapshot", "sandbox_write_file",
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("tools=%v want %v", names, want)
	}
	for _, n := range names {
		if strings.Contains(n, "approv") || strings.Contains(n, "decide") {
			t.Errorf("MCP must not expose approval tools: %s", n)
		}
	}
}

func TestMCPToolCallCreateAndExecApprovalShape(t *testing.T) {
	var sawAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"sb_1","state":"ready","exec_url":"http://127.0.0.1:9/v1/sandboxes/sb_1/exec","sandbox_token":"tok"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/v1/sandboxes/sb_1/files":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	s := buildServer(client.New(ts.URL, "ak_test"))
	req := map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_create",
			"arguments": map[string]any{"template": "python", "ttl_seconds": 60},
		},
	}
	raw, _ := json.Marshal(req)
	resp := s.HandleMessage(context.Background(), raw)
	b, _ := json.Marshal(resp)
	if !strings.Contains(string(b), `sb_1`) || !strings.Contains(string(b), `sandbox_token`) {
		t.Fatalf("sandbox_create result=%s", b)
	}
	if sawAuth != "Bearer ak_test" {
		t.Errorf("auth header=%q", sawAuth)
	}
	// write_file consumes base64 and calls PUT /files.
	req = map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name": "sandbox_write_file",
			"arguments": map[string]any{
				"sandbox_id": "sb_1", "path": "a.txt", "content": "aGVsbG8=", "encoding": "base64",
			},
		},
	}
	raw, _ = json.Marshal(req)
	resp = s.HandleMessage(context.Background(), raw)
	b, _ = json.Marshal(resp)
	if !strings.Contains(string(b), `bytes`) || !strings.Contains(string(b), `ok`) {
		t.Fatalf("write_file result=%s", b)
	}
}
