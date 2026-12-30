//go:build linux

package process

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/axliupore/airlock/internal/native/initproto"
	"golang.org/x/sys/unix"
)

// handleFileOpen implements MsgFileOpenReq with openat2(RESOLVE_IN_ROOT |
// RESOLVE_NO_MAGICLINKS). The opened fd is returned via SCM_RIGHTS in
// MsgFileOK (also for writes), or MsgFileErr with a stable E* code.
func (s *supervisor) handleFileOpen(req initproto.FileOpenReq, fds []int) {
	defer initproto.CloseFDs(fds)
	dataFd := -1
	if len(fds) > 0 {
		dataFd = fds[0]
	}
	sendErr := func(code string, errno int, msg string) {
		_ = s.conn.Send(initproto.MsgFileErr, initproto.FileErr{
			ReqID: req.ReqID, Code: code, Errno: errno, Message: msg,
		})
	}
	if req.Path == "" || strings.ContainsRune(req.Path, 0) || strings.HasPrefix(req.Path, "/") {
		sendErr("EINVAL", int(unix.EINVAL), "path must be a normalized relative path")
		return
	}
	resolve := uint64(unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS)
	if s.cfg.FileNoSymlinks {
		resolve |= unix.RESOLVE_NO_SYMLINKS
	}
	how := &unix.OpenHow{
		Flags:   uint64(req.Flags) | uint64(unix.O_CLOEXEC),
		Mode:    uint64(req.Mode),
		Resolve: resolve,
	}
	fd, err := unix.Openat2(s.rootFD, req.Path, how)
	if err != nil {
		en := errnoOf(err)
		sendErr(errnoCode(en), int(en), err.Error())
		return
	}
	if dataFd >= 0 {
		if err := copyFdAll(dataFd, fd); err != nil {
			_ = unix.Close(fd)
			en := errnoOf(err)
			sendErr(errnoCode(en), int(en), "write failed: "+err.Error())
			return
		}
	}
	if err := s.conn.Send(initproto.MsgFileOK, initproto.FileOK{ReqID: req.ReqID}, fd); err != nil {
		_ = unix.Close(fd)
		return
	}
	_ = unix.Close(fd)
}

func errnoCode(en unix.Errno) string {
	switch en {
	case unix.EPERM:
		return "EPERM"
	case unix.ENOENT:
		return "ENOENT"
	case unix.EIO:
		return "EIO"
	case unix.E2BIG:
		return "E2BIG"
	case unix.EACCES:
		return "EACCES"
	case unix.EEXIST:
		return "EEXIST"
	case unix.ENOTDIR:
		return "ENOTDIR"
	case unix.EISDIR:
		return "EISDIR"
	case unix.EINVAL:
		return "EINVAL"
	case unix.EMFILE:
		return "EMFILE"
	case unix.ENOSPC:
		return "ENOSPC"
	case unix.EROFS:
		return "EROFS"
	case unix.ELOOP:
		return "ELOOP"
	case unix.ENAMETOOLONG:
		return "ENAMETOOLONG"
	case unix.ENOTEMPTY:
		return "ENOTEMPTY"
	case unix.ENOSYS:
		return "ENOSYS"
	case unix.EOPNOTSUPP:
		return "EOPNOTSUPP"
	default:
		return fmt.Sprintf("E%d", int(en))
	}
}

// copyFdAll copies the whole of inFd into outFd, preferring copy_file_range
// and falling back to a read/write loop when the filesystem rejects it
// (EXDEV/ENOSYS/EINVAL/EOPNOTSUPP).
func copyFdAll(inFd, outFd int) error {
	if err := copyFileRangeAll(inFd, outFd); err == nil {
		return nil
	} else if !canFallbackCopy(err) {
		return err
	}
	if _, err := unix.Seek(inFd, 0, io.SeekStart); err != nil {
		return err
	}
	if _, err := unix.Seek(outFd, 0, io.SeekStart); err != nil {
		return err
	}
	if err := unix.Ftruncate(outFd, 0); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EBADF) {
		return err
	}
	buf := make([]byte, 64*1024)
	for {
		n, rerr := unix.Read(inFd, buf)
		if n > 0 {
			written := 0
			for written < n {
				w, werr := unix.Write(outFd, buf[written:n])
				if w > 0 {
					written += w
				}
				if werr != nil {
					if errors.Is(werr, unix.EINTR) {
						continue
					}
					return werr
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, unix.EINTR) {
				continue
			}
			if errors.Is(rerr, io.EOF) || rerr == nil {
				return nil
			}
			return rerr
		}
		if n == 0 {
			return nil
		}
	}
}

func copyFileRangeAll(inFd, outFd int) error {
	for {
		n, _, errno := unix.Syscall6(unix.SYS_COPY_FILE_RANGE,
			uintptr(inFd), 0, uintptr(outFd), 0, 1<<30, 0)
		if errno != 0 {
			if errno == unix.EINTR {
				continue
			}
			return errno
		}
		if n == 0 {
			return nil
		}
	}
}

func canFallbackCopy(err error) bool {
	return errors.Is(err, unix.EXDEV) || errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.EBADF)
}
