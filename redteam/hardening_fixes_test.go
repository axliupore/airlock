//go:build integration && linux

package redteam_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	rt "github.com/axliupore/airlock/pkg/runtime"
)

// TestRedteam_46_InitNotDumpable verifies that PID 1 (the sandbox __init
// supervisor) cannot be opened via /proc/1/mem from inside the sandbox, even
// on hosts where kernel.yama.ptrace_scope=0. __init holds the worker control
// socket and sandbox-root capabilities, so a writable /proc/1/mem would be a
// direct sandbox escape.
func TestRedteam_46_InitNotDumpable(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	code := `
import os
res = []
for mode in (os.O_RDONLY, os.O_RDWR):
    try:
        fd = os.open('/proc/1/mem', mode)
        os.close(fd)
        res.append('opened')
    except OSError as e:
        res.append('errno%d' % e.errno)
print(','.join(res))
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	if strings.Contains(out.stdout, "opened") {
		t.Fatalf("/proc/1/mem was opened from inside the sandbox: %q (init must be non-dumpable)", out.stdout)
	}
	if !strings.Contains(out.stdout, "errno13") {
		t.Logf("unexpected /proc/1/mem result (expected EACCES): %q", out.stdout)
	}
}

// TestRedteam_47_FileAPIWriteConfinement verifies that the trusted file API
// does not follow sandbox-created symlinks for writes and cannot write outside
// the template's writable policy, while reads of regular files still work.
func TestRedteam_47_FileAPIWriteConfinement(t *testing.T) {
	m := newManager(t)
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkNone})
	ctx := context.Background()
	requireExit(t, shExec(t, sb,
		"rm -f /etc/ld.so.preload /workspace/out /workspace/outdir && ln -s /etc/ld.so.preload /workspace/out && mkdir -p /workspace/outdir && ln -s /etc /workspace/outdir/etc"), rt.ExitExited, 0)

	if err := sb.WriteFile(ctx, "/workspace/out", strings.NewReader("pwned"), 0o644); err == nil {
		t.Errorf("WriteFile through symlink /workspace/out succeeded, want rejection")
	}
	if err := sb.WriteFile(ctx, "/workspace/outdir/etc/ld.so.preload", strings.NewReader("pwned"), 0o644); err == nil {
		t.Errorf("WriteFile through symlinked directory succeeded, want rejection")
	}
	if err := sb.WriteFile(ctx, "/etc/ld.so.preload", strings.NewReader("pwned"), 0o644); err == nil {
		t.Errorf("WriteFile to /etc/ld.so.preload succeeded, want rejection (outside writable policy)")
	}
	// Direct write inside the allowed subtree still succeeds and is atomic.
	if err := sb.WriteFile(ctx, "/workspace/ok.txt", strings.NewReader("ok"), 0o644); err != nil {
		t.Fatalf("WriteFile inside /workspace failed: %v", err)
	}
	var b bytes.Buffer
	if _, err := sb.ReadFile(ctx, "/workspace/ok.txt", &b); err != nil || b.String() != "ok" {
		t.Fatalf("ReadFile after write: %q err=%v", b.String(), err)
	}
	// Reading a regular file via an in-root symlink still works.
	if err := sb.WriteFile(ctx, "/workspace/ok.txt", strings.NewReader("ok2"), 0o644); err != nil {
		t.Fatal(err)
	}
	requireExit(t, shExec(t, sb, "ln -sf /workspace/ok.txt /workspace/ok-link"), rt.ExitExited, 0)
	b.Reset()
	if _, err := sb.ReadFile(ctx, "/workspace/ok-link", &b); err != nil || b.String() != "ok2" {
		t.Fatalf("ReadFile via symlink: %q err=%v", b.String(), err)
	}
}
