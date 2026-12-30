//go:build integration && linux

package redteam_test

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/native/snapshot"
)

type snapshotTarEntry struct {
	hdr  tar.Header
	data string
}

func buildSnapshotTarZstd(t *testing.T, entries []snapshotTarEntry) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == tar.TypeReg || h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
			h.Size = int64(len(e.data))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatalf("tar header %q: %v", h.Name, err)
		}
		if len(e.data) > 0 {
			if _, err := tw.Write([]byte(e.data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("zstd", "-q", "-c")
	cmd.Stdin = &tarBuf
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("zstd compress: %v", err)
	}
	return out
}

// TestRedteam_45_SnapshotExtractionTraversalAndLinks ensures a malicious
// snapshot layer cannot write outside its extraction directory, cannot use a
// symlink or hardlink to read a host secret, and has setuid bits stripped.
func TestRedteam_45_SnapshotExtractionTraversalAndLinks(t *testing.T) {
	base, err := os.MkdirTemp("", "airlock-rt-snap-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	pid := os.Getpid()
	hostSecretPath := filepath.Join(base, fmt.Sprintf("host_secret_%d", pid))
	if err := os.WriteFile(hostSecretPath, []byte("SNAPSHOT_HOST_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	extract := func(name string, entries []snapshotTarEntry, dest string) error {
		raw := buildSnapshotTarZstd(t, entries)
		return snapshot.ExtractStream(ctx, bytes.NewReader(raw), dest, 12345, 12345)
	}
	// Path traversal ("../member") must never create a file outside dest.
	escapeName := fmt.Sprintf("airlock_rt_dotdot_escape_%d.txt", pid)
	outside := filepath.Join(base, escapeName)
	_ = os.Remove(outside)
	dest1 := filepath.Join(base, "layer-dotdot")
	err = extract("dotdot", []snapshotTarEntry{{
		hdr:  tar.Header{Name: "../" + escapeName, Typeflag: tar.TypeReg, Mode: 0o644},
		data: "ESCAPED",
	}}, dest1)
	if _, statErr := os.Stat(outside); statErr == nil {
		t.Fatalf("snapshot tar with ../ member escaped extraction dir (err=%v): %s created", err, outside)
	}
	_ = os.RemoveAll(dest1)

	// Absolute member names must not write to the host root.
	absName := fmt.Sprintf("/tmp/airlock_rt_abs_escape_%d.txt", pid)
	_ = os.Remove(absName)
	dest2 := filepath.Join(base, "layer-abs")
	err = extract("abs", []snapshotTarEntry{{
		hdr:  tar.Header{Name: absName, Typeflag: tar.TypeReg, Mode: 0o644},
		data: "ESCAPED",
	}}, dest2)
	if _, statErr := os.Stat(absName); statErr == nil {
		t.Fatalf("snapshot tar with absolute member escaped extraction dir (err=%v): %s created", err, absName)
	}
	_ = os.RemoveAll(dest2)

	// Symlink-followed-by-member inside the layer must not write into /tmp.
	symlinkEscape := fmt.Sprintf("/tmp/airlock_rt_symlink_escape_%d.txt", pid)
	_ = os.Remove(symlinkEscape)
	dest3 := filepath.Join(base, "layer-symlink")
	err = extract("symlink", []snapshotTarEntry{
		{hdr: tar.Header{Name: "escape", Typeflag: tar.TypeSymlink, Linkname: "/tmp", Mode: 0o777}},
		{hdr: tar.Header{Name: "escape/" + filepath.Base(symlinkEscape), Typeflag: tar.TypeReg, Mode: 0o644}, data: "ESCAPED"},
	}, dest3)
	if _, statErr := os.Stat(symlinkEscape); statErr == nil {
		t.Fatalf("snapshot tar symlink member escaped extraction dir (err=%v): %s created", err, symlinkEscape)
	}
	_ = os.RemoveAll(dest3)

	// Hardlink to a host secret must not create a link inside the layer that
	// aliases host data. Try both absolute and relative-to-tmpdir targets.
	for i, linkname := range []string{hostSecretPath, "../" + filepath.Base(hostSecretPath)} {
		dest := filepath.Join(base, fmt.Sprintf("layer-hardlink-%d", i))
		err := extract("hardlink", []snapshotTarEntry{{
			hdr: tar.Header{Name: "stolen", Typeflag: tar.TypeLink, Linkname: linkname, Mode: 0o644},
		}}, dest)
		if data, rerr := os.ReadFile(filepath.Join(dest, "stolen")); rerr == nil {
			if strings.Contains(string(data), "SNAPSHOT_HOST_SECRET") {
				t.Fatalf("snapshot hardlink %q leaked host secret into layer (extract err=%v)", linkname, err)
			}
		}
		_ = os.RemoveAll(dest)
	}

	// Legitimate archive: setuid bit must be cleared and ownership normalized.
	dest4 := filepath.Join(base, "layer-legit")
	if err := extract("legit", []snapshotTarEntry{{
		hdr:  tar.Header{Name: "suidprobe", Typeflag: tar.TypeReg, Mode: 0o4755},
		data: "ok",
	}}, dest4); err != nil {
		t.Fatalf("legitimate snapshot extract failed: %v", err)
	}
	fi, err := os.Lstat(filepath.Join(dest4, "suidprobe"))
	if err != nil {
		t.Fatalf("stat suidprobe: %v", err)
	}
	if fi.Mode()&os.ModeSetuid != 0 {
		t.Errorf("setuid bit survived snapshot extraction: mode=%v", fi.Mode())
	}
}
