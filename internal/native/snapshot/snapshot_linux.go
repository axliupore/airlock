//go:build linux

// Package snapshot implements filesystem-consistent snapshots of a sandbox's
// writable overlay upper layer: freeze the session cgroup, syncfs the upper
// filesystem, archive upper as tar+zstd preserving xattrs/ACLs/whiteouts, and
// extract snapshot layers back into per-worker read-only lower caches.
package snapshot

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Freeze writes cgroup.freeze=1 on cgroupPath (covering the whole subtree)
// and waits until cgroup.events reports frozen 1. The returned function
// unfreezes the cgroup; it is safe to call even after a partial failure.
func Freeze(cgroupPath string) (unfreeze func() error, err error) {
	freezeFile := filepath.Join(cgroupPath, "cgroup.freeze")
	if _, statErr := os.Stat(freezeFile); statErr != nil {
		return func() error { return nil }, fmt.Errorf("snapshot: cgroup.freeze unavailable at %s: %w", freezeFile, statErr)
	}
	if err := os.WriteFile(freezeFile, []byte("1"), 0o644); err != nil {
		return func() error { return nil }, fmt.Errorf("snapshot: freeze %s: %w", cgroupPath, err)
	}
	unfreeze = func() error {
		if err := os.WriteFile(freezeFile, []byte("0"), 0o644); err != nil {
			return fmt.Errorf("snapshot: unfreeze %s: %w", cgroupPath, err)
		}
		return nil
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		frozen, ferr := cgroupFrozen(filepath.Join(cgroupPath, "cgroup.events"))
		if ferr == nil && frozen {
			return unfreeze, nil
		}
		if time.Now().After(deadline) {
			_ = unfreeze()
			if ferr != nil {
				return func() error { return nil }, fmt.Errorf("snapshot: waiting for frozen: %w", ferr)
			}
			return func() error { return nil }, fmt.Errorf("snapshot: cgroup %s did not report frozen=1", cgroupPath)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func cgroupFrozen(eventsPath string) (bool, error) {
	raw, err := os.ReadFile(eventsPath)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "frozen" {
			return fields[1] == "1", nil
		}
	}
	return false, fmt.Errorf("frozen field not found in %s", eventsPath)
}

// SyncFS flushes the filesystem containing path (host context).
func SyncFS(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("snapshot: open %s for syncfs: %w", path, err)
	}
	defer f.Close()
	if err := unix.Syncfs(int(f.Fd())); err != nil {
		return fmt.Errorf("snapshot: syncfs %s: %w", path, err)
	}
	return nil
}

// ArchiveUpper archives ONLY upper as a tar+zstd stream into destPath and
// returns its sha256 hex digest and byte size. Xattrs, ACLs, numeric owners
// and whiteout character devices are preserved.
func ArchiveUpper(ctx context.Context, upper, destPath string) (digest string, size int64, err error) {
	if _, err := os.Stat(upper); err != nil {
		return "", 0, fmt.Errorf("snapshot: upper %s: %w", upper, err)
	}
	tarBin, err := exec.LookPath("tar")
	if err != nil {
		return "", 0, fmt.Errorf("snapshot: tar not found: %w", err)
	}
	zstdBin, err := exec.LookPath("zstd")
	if err != nil {
		return "", 0, fmt.Errorf("snapshot: zstd not found: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return "", 0, err
	}
	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(destPath)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		cleanup()
		return "", 0, err
	}
	tarCmd := exec.CommandContext(ctx, tarBin,
		"--xattrs", "--xattrs-include=*", "--acls", "--numeric-owner",
		"-C", upper, "-cf", "-", ".")
	zstdCmd := exec.CommandContext(ctx, zstdBin, "-q", "-T0", "-3", "-c")
	h := sha256.New()
	zstdCmd.Stdout = io.MultiWriter(out, h)
	tarCmd.Stdout = pw
	zstdCmd.Stdin = pr
	var errBuf bytes.Buffer
	tarCmd.Stderr = &errBuf
	zstdCmd.Stderr = &errBuf
	if err := zstdCmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		cleanup()
		return "", 0, err
	}
	if err := tarCmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		_ = zstdCmd.Wait()
		cleanup()
		return "", 0, err
	}
	_ = pw.Close()
	_ = pr.Close()
	tarErr := tarCmd.Wait()
	zstdErr := zstdCmd.Wait()
	if tarErr != nil || zstdErr != nil {
		cleanup()
		return "", 0, fmt.Errorf("snapshot: archive upper failed (tar=%v zstd=%v): %s", tarErr, zstdErr, strings.TrimSpace(errBuf.String()))
	}
	_ = out.Sync()
	if err := out.Close(); err != nil {
		_ = os.Remove(destPath)
		return "", 0, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return sum, fileSize(destPath), nil
}

// ExtractStream decompresses and extracts a tar.zstd snapshot layer into
// destDir atomically (via a temp dir + rename). Every extracted inode is
// chowned to sharedUID:sharedGID and modes are normalized so the shared
// read-only lower cache can be used by forks with different per-sandbox host
// uid mappings (each sandbox maps container uid/gid 65536 to sharedUID).
func ExtractStream(ctx context.Context, r io.Reader, destDir string, sharedUID, sharedGID int) error {
	if _, err := os.Stat(destDir); err == nil {
		_, _ = io.Copy(io.Discard, r)
		return nil
	}
	zstdBin, err := exec.LookPath("zstd")
	if err != nil {
		return fmt.Errorf("snapshot: zstd not found: %w", err)
	}
	tarBin, err := exec.LookPath("tar")
	if err != nil {
		return fmt.Errorf("snapshot: tar not found: %w", err)
	}
	parent := filepath.Dir(destDir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	_ = os.Chmod(parent, 0o755)
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	tmpDir := fmt.Sprintf("%s.tmp-%s", destDir, hex.EncodeToString(rb[:]))
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	pr, pw, err := os.Pipe()
	if err != nil {
		cleanup()
		return err
	}
	zstdCmd := exec.CommandContext(ctx, zstdBin, "-d", "-q", "-c", "-")
	tarCmd := exec.CommandContext(ctx, tarBin,
		"--xattrs", "--xattrs-include=*", "--acls", "--numeric-owner",
		"-C", tmpDir, "-xf", "-")
	zstdCmd.Stdin = r
	zstdCmd.Stdout = pw
	tarCmd.Stdin = pr
	var errBuf bytes.Buffer
	zstdCmd.Stderr = &errBuf
	tarCmd.Stderr = &errBuf
	if err := zstdCmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		cleanup()
		return err
	}
	if err := tarCmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		_ = zstdCmd.Wait()
		cleanup()
		return err
	}
	_ = pw.Close()
	_ = pr.Close()
	zstdErr := zstdCmd.Wait()
	tarErr := tarCmd.Wait()
	if zstdErr != nil || tarErr != nil {
		cleanup()
		return fmt.Errorf("snapshot: extract layer failed (zstd=%v tar=%v): %s", zstdErr, tarErr, strings.TrimSpace(errBuf.String()))
	}
	if err := normalizeTree(tmpDir, sharedUID, sharedGID); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpDir, destDir); err != nil {
		if _, statErr := os.Stat(destDir); statErr == nil {
			cleanup()
			return nil
		}
		cleanup()
		return fmt.Errorf("snapshot: install layer %s: %w", destDir, err)
	}
	return nil
}

// normalizeTree clears setuid/setgid and makes regular files/dirs accessible
// to any mapped sandbox uid (see ExtractStream doc). Whiteout device nodes,
// symlinks and special files are left untouched.
func normalizeTree(root string, sharedUID, sharedGID int) error {
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			if err := os.Lchown(root, sharedUID, sharedGID); err != nil {
				return err
			}
			return os.Chmod(root, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		// Lchown works for symlinks, device whiteouts and normal entries.
		if err := os.Lchown(p, sharedUID, sharedGID); err != nil {
			return err
		}
		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			return nil
		}
		perm := mode.Perm() &^ (os.ModeSetuid | os.ModeSetgid)
		switch {
		case mode.IsDir():
			perm |= 0o777
		case mode.IsRegular():
			perm |= 0o666
		default:
			return nil
		}
		if err := os.Chmod(p, perm); err != nil && !errors.Is(err, os.ErrPermission) {
			return nil
		}
		return nil
	})
}

func fileSize(p string) int64 {
	fi, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return fi.Size()
}
