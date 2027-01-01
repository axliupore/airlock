package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecRecorderFormat(t *testing.T) {
	dir := t.TempDir()
	rec := newExecRecorder(dir, "sb_test1", "ex_abc1234", "bash", 24, 80, 0)
	if rec == nil {
		t.Fatal("recorder not created")
	}
	rec.Output("hello ")
	rec.Input("ls\r")
	rec.Output("world\n")
	rec.Close()
	rec.Close() // idempotent

	p := filepath.Join(dir, "recordings", "sb_test1", "ex_abc1234.cast")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read cast: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected header + 3 events, got %d lines", len(lines))
	}
	var hdr struct {
		Version int    `json:"version"`
		Width   int    `json:"width"`
		Height  int    `json:"height"`
		Command string `json:"command"`
		Airlock struct {
			SandboxID string `json:"sandbox_id"`
			ExecID    string `json:"exec_id"`
		} `json:"airlock"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &hdr); err != nil {
		t.Fatalf("header: %v", err)
	}
	if hdr.Version != 2 || hdr.Width != 80 || hdr.Height != 24 || hdr.Command != "bash" ||
		hdr.Airlock.SandboxID != "sb_test1" || hdr.Airlock.ExecID != "ex_abc1234" {
		t.Fatalf("header mismatch: %+v", hdr)
	}
	for _, want := range []struct {
		line int
		kind string
		data string
	}{{1, "o", "hello "}, {2, "i", "ls\r"}, {3, "o", "world\n"}} {
		var ev []json.RawMessage
		if err := json.Unmarshal([]byte(lines[want.line]), &ev); err != nil || len(ev) != 3 {
			t.Fatalf("event line %d: %v", want.line, err)
		}
		var kind string
		_ = json.Unmarshal(ev[1], &kind)
		var data string
		_ = json.Unmarshal(ev[2], &data)
		if kind != want.kind || data != want.data {
			t.Fatalf("event %d: got [%s %q], want [%s %q]", want.line, kind, data, want.kind, want.data)
		}
	}
}

func TestExecRecorderCap(t *testing.T) {
	dir := t.TempDir()
	rec := newExecRecorder(dir, "sb_t", "ex_cap001", "cmd", 0, 0, 100)
	if rec == nil {
		t.Fatal("recorder not created")
	}
	big := strings.Repeat("x", 512)
	for i := 0; i < 100; i++ {
		rec.Output(big)
	}
	if !rec.Capped() {
		t.Fatal("expected cap to trigger")
	}
	rec.Close()
	fi, err := os.Stat(filepath.Join(dir, "recordings", "sb_t", "ex_cap001.cast"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > 200*1024 {
		t.Fatalf("cast exceeded sane bound: %d", fi.Size())
	}
}

func TestExecRecorderDisabled(t *testing.T) {
	if r := newExecRecorder(t.TempDir(), "sb_d", "ex_dis001", "cmd", 0, 0, -1); r != nil {
		t.Fatal("negative max must disable recording")
	}
	// Methods on a nil recorder must be no-ops.
	var r *execRecorder
	r.Output("x")
	r.Input("y")
	r.Close()
	if r.Capped() {
		t.Fatal("nil recorder cannot be capped")
	}
}

func TestListAndOpenRecording(t *testing.T) {
	dir := t.TempDir()
	rec := newExecRecorder(dir, "sb_l", "ex_one001", "cmd", 0, 0, 0)
	rec.Output("a")
	rec.Close()
	rec2 := newExecRecorder(dir, "sb_l", "ex_two001", "cmd", 0, 0, 0)
	rec2.Output("b")
	rec2.Close()

	recs, err := listRecordings(dir, "sb_l")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("want 2 recordings, got %d", len(recs))
	}
	if _, size, err := openRecording(dir, "sb_l", "ex_one001"); err != nil || size == 0 {
		t.Fatalf("open ex_one001: size=%d err=%v", size, err)
	}
	// Traversal and malformed ids must be rejected.
	if _, _, err := openRecording(dir, "sb_l", "../../etc/passwd"); err == nil {
		t.Fatal("traversal id must be rejected")
	}
	if _, _, err := openRecording(dir, "sb_l", "not-an-exec-id"); err == nil {
		t.Fatal("malformed id must be rejected")
	}
	if _, err := listRecordings(dir, "sb_missing"); err != nil {
		t.Fatalf("empty sandbox list should not error: %v", err)
	}
}
