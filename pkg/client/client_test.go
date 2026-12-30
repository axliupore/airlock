package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestExecApprovalRequiredAndExit(t *testing.T) {
	mode := "approval"
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sb-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		var first map[string]any
		if err := c.ReadJSON(&first); err != nil {
			return
		}
		if mode == "approval" {
			_ = c.WriteJSON(map[string]any{"type": "error", "code": "approval_required", "approval_id": "apr_1", "message": "needs approval"})
			return
		}
		_ = c.WriteJSON(map[string]any{"type": "stdout", "data": "hi\n"})
		_ = c.WriteJSON(map[string]any{"type": "exit", "reason": "exited", "exit_code": 0, "usage": map[string]any{"cpu_usec": 10}})
	}))
	defer ts.Close()
	c := New("http://unused", "key")
	sb := Sandbox{ID: "sb1", ExecURL: ts.URL + "/v1/sandboxes/sb1/exec", SandboxToken: "sb-token"}
	_, err := c.Exec(context.Background(), sb, ExecOptions{Cmd: []string{"echo", "hi"}})
	ae, ok := IsApprovalRequired(err)
	if !ok || ae.ApprovalID != "apr_1" || ae.Code != "approval_required" {
		t.Fatalf("err=%v approval=%+v", err, ae)
	}
	mode = "exit"
	res, err := c.Exec(context.Background(), sb, ExecOptions{Cmd: []string{"echo", "hi"}})
	if err != nil || res.Stdout != "hi\n" || res.Reason != "exited" || res.Usage.CPUUsec != 10 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestFilesAndAPIError(t *testing.T) {
	var putBody, putPath, putMode string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ak" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodPut:
			buf := make([]byte, 16)
			n, _ := r.Body.Read(buf)
			putBody, putPath, putMode = string(buf[:n]), r.URL.Query().Get("path"), r.Header.Get("X-File-Mode")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case http.MethodGet:
			if r.URL.Query().Get("list") == "1" {
				_, _ = w.Write([]byte(`{"entries":[{"name":"a.txt","size":3,"is_dir":false}]}`))
				return
			}
			if r.URL.Query().Get("path") == "missing" {
				w.WriteHeader(404)
				_, _ = w.Write([]byte(`{"code":"file_read_failed","message":"ENOENT"}`))
				return
			}
			_, _ = w.Write([]byte("hello"))
		}
	}))
	defer ts.Close()
	c := New(ts.URL, "ak")
	if err := c.WriteFile(context.Background(), "sb1", "/workspace/a.txt", []byte("abc"), "0755"); err != nil {
		t.Fatal(err)
	}
	if putBody != "abc" || putPath != "/workspace/a.txt" || putMode != "0755" {
		t.Fatalf("put body=%q path=%q mode=%q", putBody, putPath, putMode)
	}
	data, err := c.ReadFile(context.Background(), "sb1", "/workspace/a.txt")
	if err != nil || string(data) != "hello" {
		t.Fatalf("read=%q err=%v", data, err)
	}
	entries, err := c.ListFiles(context.Background(), "sb1", ".")
	if err != nil || len(entries) != 1 || entries[0].Name != "a.txt" {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	_, err = c.ReadFile(context.Background(), "sb1", "missing")
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.Status != 404 || apiErr.Code != "file_read_failed" || !strings.Contains(apiErr.Error(), "ENOENT") {
		t.Fatalf("err=%v", err)
	}
}
