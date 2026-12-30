package worker

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestUIDAllocator(t *testing.T) {
	a, err := NewUIDAllocator(100000, 3)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uint32]bool{}
	slots := []int{}
	for i := 0; i < 3; i++ {
		slot, uid, gid, err := a.Alloc()
		if err != nil {
			t.Fatalf("alloc %d: %v", i, err)
		}
		if uid != gid || uid != 100000+uint32(slot)*65536 {
			t.Fatalf("unexpected range uid=%d gid=%d slot=%d", uid, gid, slot)
		}
		if seen[uid] {
			t.Fatalf("duplicate uid range %d", uid)
		}
		seen[uid] = true
		slots = append(slots, slot)
	}
	if a.InUse() != 3 {
		t.Fatalf("InUse=%d, want 3", a.InUse())
	}
	if _, _, _, err := a.Alloc(); err == nil {
		t.Fatal("expected exhaustion error")
	}
	a.Free(slots[1])
	slot, uid, _, err := a.Alloc()
	if err != nil {
		t.Fatal(err)
	}
	if slot != slots[1] || uid != 100000+uint32(slots[1])*65536 {
		t.Fatalf("reused slot=%d uid=%d, want slot=%d", slot, uid, slots[1])
	}
	a.Free(999) // out of range is ignored
	if _, err := NewUIDAllocator(100000, 0); err == nil {
		t.Fatal("zero slots should fail")
	}
	// Check 32-bit overflow guard.
	if _, err := NewUIDAllocator(0xffffff00, 10); err == nil {
		t.Fatal("overflowing range should fail")
	}
}

func TestTemplateManifestParsing(t *testing.T) {
	// Load the real python template if it has been built; otherwise skip.
	_, thisFile, _, _ := runtime.Caller(0)
	dir := filepath.Join(filepath.Dir(thisFile), "..", "..", "templates", "python", "build")
	tmpl, err := LoadTemplateDir(dir)
	if err != nil {
		t.Skipf("python template not built: %v", err)
	}
	if tmpl.Name != "python" || tmpl.Workdir != "/workspace" {
		t.Fatalf("unexpected template: name=%q workdir=%q", tmpl.Name, tmpl.Workdir)
	}
	if len(tmpl.Layers) != 1 {
		t.Fatalf("layers=%v, want 1", tmpl.Layers)
	}
	if tmpl.Seccomp.Mode != "deny" {
		t.Fatalf("seccomp mode=%q, want deny", tmpl.Seccomp.Mode)
	}
	if tmpl.Env["PATH"] == "" || tmpl.Resources.MemoryBytes == 0 {
		t.Fatalf("template defaults missing: env=%v resources=%+v", tmpl.Env, tmpl.Resources)
	}
}
