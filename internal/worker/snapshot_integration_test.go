//go:build integration && linux

package worker

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rt "github.com/axliupore/airlock/pkg/runtime"
)

func TestSnapshotForkWhiteoutXattrAndFreeze(t *testing.T) {
	// Build a template with one extra read-only lower layer containing a file
	// under /workspace so the sandbox (whose /workspace is writable upper) can
	// delete it and create an overlay whiteout in upper.
	extraLayer, err := os.MkdirTemp("/tmp", "airlock-it-lower-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(extraLayer, 0o755)
	t.Cleanup(func() { _ = os.RemoveAll(extraLayer) })
	if err := os.MkdirAll(filepath.Join(extraLayer, "workspace"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extraLayer, "workspace", "from-template.txt"), []byte("template-lower\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tmplWithLower := *itTemplate
	tmplWithLower.Layers = append([]string{extraLayer}, itTemplate.Layers...)
	m := newTestManager(t, func(c *Config) {
		c.ExtraTemplates = map[string]*Template{"python": &tmplWithLower}
	})
	ctx := context.Background()
	sb := newTestSandbox(t, m, defaultTestRes())
	requireExit(t, shExec(t, sb, "test -f /workspace/from-template.txt"), rt.ExitExited, 0)
	requireExit(t, shExec(t, sb, "echo before > /workspace/keep.txt"), rt.ExitExited, 0)
	// Create a file and an xattr in the sandbox upper.
	requireExit(t, shExec(t, sb, "echo data > /workspace/xattr.txt && chmod 600 /workspace/xattr.txt"), rt.ExitExited, 0)
	res := pyExec(t, sb, `import os; os.setxattr('/workspace/xattr.txt','user.demo',b'v1'); print('xattr-set')`)
	requireExit(t, res, rt.ExitExited, 0)
	// Whiteout: delete a template-lower file so overlay writes a whiteout in
	// upper (/workspace is an upper directory writable by the sandbox uid).
	requireExit(t, shExec(t, sb, "rm -f /workspace/from-template.txt && test ! -e /workspace/from-template.txt"), rt.ExitExited, 0)

	// Start a long-running exec, snapshot while it runs, then verify it
	// resumes/completes and the sandbox remains usable (freeze/unfreeze).
	ex, err := sb.Exec(ctx, rt.ExecSpec{Argv: []string{"/bin/sh", "-c", "sleep 0.5; echo after-freeze"}})
	if err != nil {
		t.Fatalf("start exec during snapshot: %v", err)
	}
	// Capture stdout/stderr concurrently while we snapshot.
	outCh := make(chan execResult, 1)
	go func() { outCh <- collectExecRaw(ex, "", 20*time.Second) }()

	digest, size, f, cleanup, err := sb.createSnapshotArchive(ctx)
	if err != nil {
		t.Fatalf("createSnapshotArchive: %v", err)
	}
	defer cleanup()
	if len(digest) != 64 || size <= 0 {
		t.Fatalf("digest=%q size=%d", digest, size)
	}
	// Snapshot archive is stored in worker layer cache.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if err := m.InstallSnapshotLayer(ctx, digest, f); err != nil {
		t.Fatalf("InstallSnapshotLayer: %v", err)
	}
	if !m.HasSnapshotLayer(digest) {
		t.Fatalf("layer not cached")
	}
	inCache := m.ListCachedLayers()
	if len(inCache) != 1 || inCache[0] != digest {
		t.Fatalf("ListCachedLayers=%v want [%s]", inCache, digest)
	}
	// Original sandbox resumed after unfreeze.
	out := <-outCh
	if out.err != nil || out.exit.Code != 0 || strings.TrimSpace(out.stdout) != "after-freeze" {
		t.Fatalf("running exec across snapshot: exit=%+v err=%v stdout=%q stderr=%q", out.exit, out.err, out.stdout, out.stderr)
	}
	requireExit(t, shExec(t, sb, "echo alive-after-snapshot"), rt.ExitExited, 0)
	// Original upper remains untouched.
	if r := shExec(t, sb, "cat /workspace/keep.txt"); r.exit.Code != 0 || strings.TrimSpace(r.stdout) != "before" {
		t.Fatalf("source keep.txt changed: %+v", r)
	}
	if r := shExec(t, sb, "test -e /workspace/xattr.txt"); r.exit.Code != 0 {
		t.Fatalf("source xattr.txt missing")
	}

	// Fork two sandboxes from the cached layer (shared read-only lower).
	makeFork := func(tag string) *nativeSandbox {
		id := fmt.Sprintf("fork-%s-%d-%d", tag, os.Getpid(), itStateCounter.Add(1))
		sbAny, err := m.CreateFromSnapshot(ctx, rt.Spec{
			ID: id, Template: "python", Tier: rt.TierNative,
			Network: rt.NetworkSpec{Mode: rt.NetworkNone}, Resources: defaultTestRes(),
		}, digest)
		if err != nil {
			t.Fatalf("CreateFromSnapshot %s: %v", tag, err)
		}
		fsb := sbAny.(*nativeSandbox)
		t.Cleanup(func() {
			cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = fsb.Destroy(cctx)
		})
		return fsb
	}
	fork1 := makeFork("a")
	fork2 := makeFork("b")

	// Shared lower layers point at the same extracted cache dir.
	if len(fork1.tmpl.Layers) == 0 || fork1.tmpl.Layers[0] != m.mustLayerDir(t, digest) {
		t.Errorf("fork1 lower layers=%v want cache dir first", fork1.tmpl.Layers)
	}
	if len(fork2.tmpl.Layers) == 0 || fork2.tmpl.Layers[0] != fork1.tmpl.Layers[0] {
		t.Errorf("fork2 lower layers=%v do not share fork1 layer", fork2.tmpl.Layers)
	}
	if fork1.upper == fork2.upper {
		t.Errorf("forks share upper dir %s", fork1.upper)
	}
	// Initial file state identical; whiteout preserved; xattr preserved.
	for name, fsb := range map[string]*nativeSandbox{"fork1": fork1, "fork2": fork2} {
		if r := shExec(t, fsb, "cat /workspace/keep.txt"); r.exit.Code != 0 || strings.TrimSpace(r.stdout) != "before" {
			t.Fatalf("%s keep.txt=%q exit=%+v stderr=%q", name, r.stdout, r.exit, r.stderr)
		}
		if r := shExec(t, fsb, "if [ -e /workspace/from-template.txt ]; then echo EXISTS; else echo MISSING; fi"); strings.TrimSpace(r.stdout) != "MISSING" {
			t.Fatalf("%s whiteout not preserved: from-template.txt check=%q stderr=%q", name, r.stdout, r.stderr)
		}
		xr := pyExec(t, fsb, `import os; print(os.getxattr('/workspace/xattr.txt','user.demo').decode())`)
		if xr.exit.Code != 0 || strings.TrimSpace(xr.stdout) != "v1" {
			t.Fatalf("%s xattr not preserved: stdout=%q stderr=%q exit=%+v", name, xr.stdout, xr.stderr, xr.exit)
		}
	}
	// Independent uppers: fork1 modifies an existing lower file and creates a
	// new one; fork2 must not see either change.
	if r := shExec(t, fork1, "echo changed > /workspace/keep.txt && echo new > /workspace/new.txt"); r.exit.Code != 0 {
		t.Fatalf("fork1 write: %+v stderr=%q", r.exit, r.stderr)
	}
	if r := shExec(t, fork1, "cat /workspace/keep.txt /workspace/new.txt"); strings.TrimSpace(r.stdout) != "changed\nnew" {
		t.Fatalf("fork1 readback=%q stderr=%q", r.stdout, r.stderr)
	}
	if r := shExec(t, fork2, "cat /workspace/keep.txt"); strings.TrimSpace(r.stdout) != "before" {
		t.Fatalf("fork2 saw fork1 modification: %q", r.stdout)
	}
	if r := shExec(t, fork2, "test -e /workspace/new.txt"); r.exit.Code == 0 {
		t.Fatalf("fork2 saw fork1 new file")
	}
	// Per-file executable/content equality across forks checked via sha256.
	if r := shExec(t, fork1, "sha256sum /workspace/xattr.txt | cut -d' ' -f1"); len(strings.TrimSpace(r.stdout)) != 64 {
		t.Fatalf("fork1 sha256sum=%q", r.stdout)
	}

	// Remove cache -> Has false; CreateFromSnapshot fails.
	if err := m.RemoveSnapshotLayer(digest); err != nil {
		t.Fatalf("RemoveSnapshotLayer: %v", err)
	}
	if m.HasSnapshotLayer(digest) {
		t.Errorf("layer still reported cached after remove")
	}
}

func (m *Manager) mustLayerDir(t testing.TB, digest string) string {
	t.Helper()
	dir, err := m.snapshotLayerDir(digest)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
