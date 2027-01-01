//go:build linux

package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/native/snapshot"
)

// maxSnapshotLayerBytes caps the compressed snapshot layer accepted by a
// worker. Layers are spooled to a temp file while their digest is verified.
const maxSnapshotLayerBytes = 2 << 30

func validLayerDigest(d string) bool {
	if len(d) != 64 {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func (m *Manager) snapshotLayerDir(digest string) (string, error) {
	if !validLayerDigest(digest) {
		return "", fmt.Errorf("worker: invalid snapshot layer digest %q", digest)
	}
	return filepath.Join(m.cfg.StateDir, "layers", digest), nil
}

// HasSnapshotLayer reports whether digest is extracted in the local cache.
func (m *Manager) HasSnapshotLayer(digest string) bool {
	dir, err := m.snapshotLayerDir(digest)
	if err != nil {
		return false
	}
	fi, err := os.Stat(dir)
	return err == nil && fi.IsDir()
}

// InstallSnapshotLayer extracts a tar.zstd snapshot layer into the local
// worker cache keyed by digest. Idempotent.
func (m *Manager) InstallSnapshotLayer(ctx context.Context, digest string, r io.Reader) error {
	dir, err := m.snapshotLayerDir(digest)
	if err != nil {
		return err
	}
	m.layerMu.Lock()
	defer m.layerMu.Unlock()
	if m.HasSnapshotLayer(digest) {
		_, _ = io.Copy(io.Discard, r)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	// Spool the compressed stream to a worker-only temp file while hashing it,
	// so the content actually extracted is the content that matches digest.
	tmpDir := filepath.Join(m.cfg.StateDir, "snapshot-tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(tmpDir, "layer-*.tar.zst")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, maxSnapshotLayerBytes+1))
	closeErr := tmp.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > maxSnapshotLayerBytes {
		return fmt.Errorf("worker: snapshot layer exceeds %d bytes", int64(maxSnapshotLayerBytes))
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != digest {
		return fmt.Errorf("worker: snapshot layer digest mismatch: got %s want %s", got, digest)
	}
	f, err := os.Open(tmpPath)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := snapshot.ExtractStream(ctx, f, dir, int(m.cfg.SnapshotUID), int(m.cfg.SnapshotUID)); err != nil {
		return err
	}
	return nil
}

// RemoveSnapshotLayer removes one cached layer (and any interrupted temp dirs).
func (m *Manager) RemoveSnapshotLayer(digest string) error {
	dir, err := m.snapshotLayerDir(digest)
	if err != nil {
		return err
	}
	m.layerMu.Lock()
	defer m.layerMu.Unlock()
	return os.RemoveAll(dir)
}

// ListCachedLayers returns cached layer digests sorted for reconcile GC.
func (m *Manager) ListCachedLayers() []string {
	entries, err := os.ReadDir(filepath.Join(m.cfg.StateDir, "layers"))
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() && validLayerDigest(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// createSnapshotArchive freezes the sandbox cgroup, syncfs's upper, archives
// only upper (tar --xattrs --acls --numeric-owner | zstd) to a temp file and
// unfreezes the sandbox. The caller must call cleanup.
func (sb *nativeSandbox) createSnapshotArchive(ctx context.Context) (digest string, size int64, f *os.File, cleanup func(), err error) {
	sb.snapshotMu.Lock()
	defer sb.snapshotMu.Unlock()
	sb.mu.Lock()
	dead := sb.dead || sb.destroyed
	sess := sb.session
	upper := sb.upper
	sb.mu.Unlock()
	if dead {
		return "", 0, nil, nil, fmt.Errorf("worker: sandbox %s is not running", sb.id)
	}
	if sess == nil || upper == "" {
		return "", 0, nil, nil, fmt.Errorf("worker: sandbox %s has no session/upper", sb.id)
	}
	unfreeze, err := snapshot.Freeze(sess.Path)
	if err != nil {
		return "", 0, nil, nil, err
	}
	defer func() {
		if uerr := unfreeze(); uerr != nil && err == nil {
			err = uerr
		}
	}()
	if err := snapshot.SyncFS(upper); err != nil {
		return "", 0, nil, nil, err
	}
	tmpDir := filepath.Join(sb.mgr.cfg.StateDir, "snapshot-tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return "", 0, nil, nil, err
	}
	tmp, err := os.CreateTemp(tmpDir, "snap-*.tar.zst")
	if err != nil {
		return "", 0, nil, nil, err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	digest, size, err = snapshot.ArchiveUpper(ctx, upper, tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", 0, nil, nil, err
	}
	f, err = os.Open(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", 0, nil, nil, err
	}
	cleanup = func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}
	return digest, size, f, cleanup, nil
}

// Snapshot implements runtime.Sandbox (host-side helper; CP uses the internal
// streaming endpoint instead).
func (sb *nativeSandbox) Snapshot(ctx context.Context, name string) (string, error) {
	digest, _, f, cleanup, err := sb.createSnapshotArchive(ctx)
	if err != nil {
		return "", err
	}
	_ = f.Close()
	cleanup()
	return digest, nil
}

func (s *Server) handleInternalSnapshot(w http.ResponseWriter, r *http.Request) {
	if !s.requireInternal(w, r) {
		return
	}
	id := r.PathValue("id")
	sb := s.lookupSandbox(id)
	if sb == nil {
		s.writeError(w, r, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	digest, size, f, cleanup, err := sb.createSnapshotArchive(r.Context())
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "snapshot_failed", err.Error())
		return
	}
	defer cleanup()
	w.Header().Set("Content-Type", "application/zstd")
	w.Header().Set(execsvc.HeaderSnapshotDigest, digest)
	w.Header().Set(execsvc.HeaderSnapshotSize, strconv.FormatInt(size, 10))
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleLayerHead(w http.ResponseWriter, r *http.Request) {
	if !s.requireInternal(w, r) {
		return
	}
	digest := r.PathValue("digest")
	if !validLayerDigest(digest) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.mgr.HasSnapshotLayer(digest) {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (s *Server) handleLayerPut(w http.ResponseWriter, r *http.Request) {
	if !s.requireInternal(w, r) {
		return
	}
	digest := r.PathValue("digest")
	if !validLayerDigest(digest) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_digest", "invalid snapshot layer digest")
		return
	}
	if err := s.mgr.InstallSnapshotLayer(r.Context(), digest, r.Body); err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "layer_install_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"digest": digest, "cached": true})
}

func (s *Server) handleLayerDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireInternal(w, r) {
		return
	}
	digest := r.PathValue("digest")
	if !validLayerDigest(digest) {
		s.writeError(w, r, http.StatusBadRequest, "invalid_digest", "invalid snapshot layer digest")
		return
	}
	if err := s.mgr.RemoveSnapshotLayer(digest); err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "layer_delete_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"digest": digest, "removed": true})
}

var _ = strings.TrimSpace
