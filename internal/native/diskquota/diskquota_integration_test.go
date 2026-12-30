//go:build integration && linux

package diskquota

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDiskQuotaTmpfsHardLimit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("diskquota integration test requires root")
	}
	dir := filepath.Join(t.TempDir(), "disk")
	v, err := Prepare(Config{Mode: ModeTmpfs, Dir: dir, SizeByte: 16 << 20, UID: 100000, GID: 100000})
	if err != nil {
		t.Skipf("tmpfs mode unavailable: %v", err)
	}
	defer v.Close()

	// upper and work must be on the same filesystem.
	var s1, s2 unix.Stat_t
	if err := unix.Stat(v.Upper, &s1); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(v.Work, &s2); err != nil {
		t.Fatal(err)
	}
	if s1.Dev != s2.Dev {
		t.Fatalf("upper dev=%d != work dev=%d", s1.Dev, s2.Dev)
	}
	if s1.Uid != 100000 || s1.Gid != 100000 || s2.Uid != 100000 {
		t.Fatalf("upper/work not chowned to sandbox uid: upper=%d:%d work=%d:%d", s1.Uid, s1.Gid, s2.Uid, s2.Gid)
	}

	// Writing more than the hard limit must fail with ENOSPC.
	big := make([]byte, 20<<20)
	err = os.WriteFile(filepath.Join(v.Upper, "big"), big, 0o600)
	if err == nil {
		t.Fatal("writing 20MiB into 16MiB tmpfs succeeded, want ENOSPC")
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) || errno != syscall.ENOSPC {
		t.Fatalf("write err=%v, want ENOSPC", err)
	}

	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// After Close the mount point directory is removed.
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("mount dir %s still exists after Close: %v", dir, err)
	}
}

func TestDiskQuotaLoopHardLimit(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("diskquota integration test requires root")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "disk")
	img := filepath.Join(base, "disk.img")
	v, err := Prepare(Config{Mode: ModeLoop, Dir: dir, Image: img, SizeByte: 32 << 20, UID: 100000, GID: 100000})
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			t.Skipf("loop mode unavailable in this environment: %v", err)
		}
		t.Fatalf("Prepare loop: %v", err)
	}

	var s1, s2 unix.Stat_t
	if err := unix.Stat(v.Upper, &s1); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(v.Work, &s2); err != nil {
		t.Fatal(err)
	}
	if s1.Dev != s2.Dev {
		t.Fatalf("loop mode: upper dev=%d != work dev=%d", s1.Dev, s2.Dev)
	}
	if s1.Uid != 100000 || s2.Uid != 100000 {
		t.Fatalf("loop mode: upper/work not chowned: %d %d", s1.Uid, s2.Uid)
	}
	// The disk mount should be ext4 (magic 0xEF53).
	var sf unix.Statfs_t
	if err := unix.Statfs(dir, &sf); err != nil {
		t.Fatal(err)
	}
	if sf.Type != 0xef53 {
		t.Errorf("disk fs type=0x%x, want ext4 0xef53", sf.Type)
	}

	// Write until ENOSPC. 48MiB > 32MiB image.
	big := make([]byte, 48<<20)
	err = os.WriteFile(filepath.Join(v.Upper, "big"), big, 0o600)
	if err == nil {
		t.Fatal("writing 48MiB into 32MiB loop disk succeeded, want ENOSPC")
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) || errno != syscall.ENOSPC {
		t.Fatalf("write err=%v, want ENOSPC", err)
	}
	// Image apparent size is fixed at 32MiB.
	fi, err := os.Stat(img)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != 32<<20 {
		t.Errorf("image size=%d, want %d", fi.Size(), 32<<20)
	}

	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(img); !os.IsNotExist(err) {
		t.Errorf("image %s still exists after Close: %v", img, err)
	}
	// Loop device should have been released: no loop backing file references img.
	if out, err := os.ReadFile("/sys/block/loop0/loop/backing_file"); err == nil && strings.Contains(string(out), "disk.img") {
		// This check is only meaningful for loop0; scan all loops via /sys/block.
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		still := ""
		matches, _ := filepath.Glob("/sys/block/loop*/loop/backing_file")
		for _, p := range matches {
			if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), base) {
				still = strings.TrimSpace(string(b))
			}
		}
		if still == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Errorf("loop backing file still references %s: %s", base, still)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}
