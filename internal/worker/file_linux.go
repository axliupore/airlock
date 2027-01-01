//go:build linux

package worker

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"

	"crypto/rand"
	"github.com/axliupore/airlock/internal/native/initproto"
	"github.com/axliupore/airlock/pkg/runtime"
	"golang.org/x/sys/unix"
)

type fileResp struct {
	typ     initproto.MsgType
	fds     []int
	fileErr *initproto.FileErr
	err     error
}

var errFileTooLarge = errors.New("file exceeds maximum file size")

func normalizeSandboxRelPath(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", errors.New("path contains NUL byte")
	}
	p = strings.TrimLeft(p, "/")
	if p == "" {
		return ".", nil
	}
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", errors.New("path escapes sandbox root (.. segment)")
		default:
			out = append(out, seg)
		}
	}
	if len(out) == 0 {
		return ".", nil
	}
	return strings.Join(out, "/"), nil
}

func (sb *nativeSandbox) fileOpen(ctx context.Context, rawPath string, flags uint64, mode uint32, dataFd int, atomic bool) (int, error) {
	rel, err := normalizeSandboxRelPath(rawPath)
	if err != nil {
		return -1, err
	}
	reqID, err := newFileReqID()
	if err != nil {
		return -1, err
	}
	ch := make(chan fileResp, 1)
	sb.mu.Lock()
	if sb.destroyed || sb.dead {
		sb.mu.Unlock()
		return -1, errors.New("worker: sandbox is not running")
	}
	if sb.pendingFiles == nil {
		sb.pendingFiles = make(map[string]chan fileResp)
	}
	sb.pendingFiles[reqID] = ch
	sb.mu.Unlock()
	remove := func() {
		sb.mu.Lock()
		delete(sb.pendingFiles, reqID)
		sb.mu.Unlock()
	}
	req := initproto.FileOpenReq{ReqID: reqID, Path: rel, Flags: flags, Mode: mode, Atomic: atomic}
	var sendErr error
	if dataFd >= 0 {
		sendErr = sb.conn.Send(initproto.MsgFileOpenReq, req, dataFd)
	} else {
		sendErr = sb.conn.Send(initproto.MsgFileOpenReq, req)
	}
	if sendErr != nil {
		remove()
		return -1, fmt.Errorf("worker: send file_open_req: %w", sendErr)
	}
	var resp fileResp
	select {
	case resp = <-ch:
	case <-ctx.Done():
		remove()
		// A response may have raced with cancellation; if it already carries
		// descriptors, close them instead of leaking them.
		select {
		case late := <-ch:
			initproto.CloseFDs(late.fds)
		default:
		}
		return -1, ctx.Err()
	}
	remove()
	if resp.err != nil {
		return -1, resp.err
	}
	if resp.typ == initproto.MsgFileErr && resp.fileErr != nil {
		code := resp.fileErr.Code
		if code == "" {
			code = "EIO"
		}
		msg := resp.fileErr.Message
		if msg == "" {
			msg = code
		}
		return -1, fmt.Errorf("%s (errno %d): %s", code, resp.fileErr.Errno, msg)
	}
	if len(resp.fds) == 0 {
		return -1, errors.New("worker: file_ok without fd")
	}
	fd := resp.fds[0]
	for _, extra := range resp.fds[1:] {
		_ = unix.Close(extra)
	}
	return fd, nil
}

func newFileReqID() (string, error) {
	var b [5]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "f_" + hex.EncodeToString(b[:]), nil
}

// WriteFile writes r to path inside the sandbox atomically: init writes the
// data to a temp file in the target directory and renames it over the target,
// so readers never observe a truncated/partial file. Maximum size is
// Config.MaxFileBytes.
func (sb *nativeSandbox) WriteFile(ctx context.Context, p string, r io.Reader, mode fs.FileMode) error {
	limit := sb.mgr.cfg.MaxFileBytes
	if _, err := normalizeSandboxRelPath(p); err != nil {
		return err
	}
	memfd, err := unix.MemfdCreate("airlock-file-write", unix.MFD_CLOEXEC)
	if err != nil {
		return fmt.Errorf("worker: memfd: %w", err)
	}
	f := os.NewFile(uintptr(memfd), "file-write")
	n, copyErr := io.Copy(f, io.LimitReader(r, limit+1))
	if copyErr != nil {
		_ = f.Close()
		return copyErr
	}
	if n > limit {
		_ = f.Close()
		return fmt.Errorf("%w (%d bytes > %d)", errFileTooLarge, n, limit)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return err
	}
	perm := uint32(mode.Perm())
	if perm == 0 {
		perm = 0o644
	}
	fd, err := sb.fileOpen(ctx, p, uint64(unix.O_WRONLY|unix.O_CREAT), perm, memfd, true)
	_ = f.Close()
	if err != nil {
		return err
	}
	_ = unix.Close(fd)
	return nil
}

// ReadFile reads path inside the sandbox and writes it to w. Files larger
// than Config.MaxFileBytes are rejected with errFileTooLarge.
func (sb *nativeSandbox) ReadFile(ctx context.Context, p string, w io.Writer) (int64, error) {
	limit := sb.mgr.cfg.MaxFileBytes
	fd, err := sb.fileOpen(ctx, p, uint64(unix.O_RDONLY), 0, -1, false)
	if err != nil {
		return 0, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() && fi.Size() > limit {
		return 0, fmt.Errorf("%w (%d bytes > %d)", errFileTooLarge, fi.Size(), limit)
	}
	n, err := io.Copy(w, io.LimitReader(f, limit+1))
	if err != nil {
		return n, err
	}
	if n > limit {
		return n, fmt.Errorf("%w (read > %d bytes)", errFileTooLarge, limit)
	}
	return n, nil
}

// List returns directory entries for path inside the sandbox.
func (sb *nativeSandbox) List(ctx context.Context, p string) ([]runtime.FileInfo, error) {
	fd, err := sb.fileOpen(ctx, p, uint64(unix.O_RDONLY|unix.O_DIRECTORY), 0, -1, false)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	entries, err := f.Readdir(-1)
	if err != nil {
		return nil, err
	}
	out := make([]runtime.FileInfo, 0, len(entries))
	for _, e := range entries {
		out = append(out, runtime.FileInfo{
			Name:  e.Name(),
			Size:  e.Size(),
			Mode:  e.Mode().String(),
			IsDir: e.IsDir(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
