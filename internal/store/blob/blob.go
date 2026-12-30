// Package blob implements the content-addressed blob store abstraction.
package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Info describes a stored blob.
type Info struct {
	Key       string    `json:"key"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	ModTime   time.Time `json:"mod_time"`
	ExistedAt bool      `json:"existed_at_put,omitempty"`
}

// Store is the BlobStore interface from DESIGN 3.5.
type Store interface {
	// Put streams r into the store. If key is empty the content-addressed key
	// blobs/sha256/<hex> is used. It returns the size and sha256 hex digest.
	Put(ctx context.Context, key string, r io.Reader) (size int64, sum string, err error)
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Stat(ctx context.Context, key string) (Info, error)
}

var (
	ErrNotFound   = errors.New("blob: not found")
	ErrInvalidKey = errors.New("blob: invalid key")
)

// Local stores blobs as files under a local directory (MVP; MinIO can
// implement the same interface).
type Local struct {
	Root string
}

// NewLocal creates a local blob store rooted at dir.
func NewLocal(dir string) (*Local, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return nil, err
	}
	return &Local{Root: abs}, nil
}

func (l *Local) path(key string) (string, error) {
	if key == "" || strings.ContainsRune(key, 0) || strings.HasPrefix(key, "/") {
		return "", fmt.Errorf("%w: %q", ErrInvalidKey, key)
	}
	clean := filepath.Clean(filepath.FromSlash(key))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q", ErrInvalidKey, key)
	}
	p := filepath.Join(l.Root, clean)
	rel, err := filepath.Rel(l.Root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q", ErrInvalidKey, key)
	}
	return p, nil
}

func (l *Local) Put(ctx context.Context, key string, r io.Reader) (int64, string, error) {
	if key != "" {
		if _, err := l.path(key); err != nil {
			return 0, "", err
		}
	}
	tmpDir := filepath.Join(l.Root, ".tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return 0, "", err
	}
	tmp, err := os.CreateTemp(tmpDir, "put-*")
	if err != nil {
		return 0, "", err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	h := sha256.New()
	var size int64
	buf := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			cleanup()
			return 0, "", err
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			if _, err := tmp.Write(buf[:n]); err != nil {
				cleanup()
				return 0, "", err
			}
			h.Write(buf[:n])
			size += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			cleanup()
			return 0, "", rerr
		}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if key == "" {
		key = "blobs/sha256/" + sum
	}
	dst, err := l.path(key)
	if err != nil {
		cleanup()
		return 0, "", err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return 0, "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return 0, "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		_ = os.Remove(tmpName)
		return 0, "", err
	}
	// Existing content-addressed blob is identical; replace atomically.
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return 0, "", err
	}
	return size, sum, nil
}

func (l *Local) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	p, err := l.path(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
		}
		return nil, err
	}
	return f, nil
}

func (l *Local) Delete(ctx context.Context, key string) error {
	p, err := l.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return nil
}

func (l *Local) Stat(ctx context.Context, key string) (Info, error) {
	p, err := l.path(key)
	if err != nil {
		return Info{}, err
	}
	fi, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return Info{}, fmt.Errorf("%w: %s", ErrNotFound, key)
		}
		return Info{}, err
	}
	info := Info{Key: key, Size: fi.Size(), ModTime: fi.ModTime()}
	if strings.HasPrefix(key, "blobs/sha256/") {
		info.SHA256 = strings.TrimPrefix(key, "blobs/sha256/")
	}
	return info, nil
}

// ContentKey returns the content-addressed key for a sha256 hex digest.
func ContentKey(sum string) string { return "blobs/sha256/" + sum }
