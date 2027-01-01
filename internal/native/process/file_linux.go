//go:build linux

package process

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/axliupore/airlock/internal/native/initproto"
	"github.com/axliupore/airlock/internal/native/landlock"
	"golang.org/x/sys/unix"
)

// handleFileOpen implements MsgFileOpenReq with openat2(RESOLVE_IN_ROOT |
// RESOLVE_NO_MAGICLINKS). Writes always add RESOLVE_NO_SYMLINKS so sandbox
// content cannot steer a trusted write through a symlink, and writes are
// confined to the Landlock policy's writable subtrees. Only regular files are
// writable and only regular files/directories are readable through the API
// (procfs/sysfs/devfs special files are rejected).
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
	writeIntent := fileWriteIntent(req.Flags, dataFd)
	if writeIntent && !writablePathAllowed(s.landlock, req.Path) {
		sendErr("EACCES", int(unix.EACCES), "write path is outside the sandbox writable policy")
		return
	}
	if req.Atomic && writeIntent {
		fd, err := s.atomicWrite(req, dataFd)
		if err != nil {
			en := errnoOf(err)
			sendErr(errnoCode(en), int(en), err.Error())
			return
		}
		if err := s.conn.Send(initproto.MsgFileOK, initproto.FileOK{ReqID: req.ReqID}, fd); err != nil {
			_ = unix.Close(fd)
			return
		}
		_ = unix.Close(fd)
		return
	}
	resolve := uint64(unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS)
	if writeIntent || s.cfg.FileNoSymlinks {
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
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		en := errnoOf(err)
		sendErr(errnoCode(en), int(en), err.Error())
		return
	}
	kind := st.Mode & unix.S_IFMT
	if writeIntent && kind != unix.S_IFREG {
		_ = unix.Close(fd)
		sendErr("EACCES", int(unix.EACCES), "only regular files may be written through the file API")
		return
	}
	if !writeIntent && kind != unix.S_IFREG && kind != unix.S_IFDIR {
		_ = unix.Close(fd)
		sendErr("EACCES", int(unix.EACCES), "special files cannot be read through the file API")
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

func fileWriteIntent(flags uint64, dataFd int) bool {
	const writeMask = uint64(unix.O_WRONLY | unix.O_RDWR | unix.O_CREAT | unix.O_TRUNC | unix.O_APPEND)
	if dataFd >= 0 || flags&writeMask != 0 {
		return true
	}
	// O_TMPFILE is defined as (__O_TMPFILE | O_DIRECTORY), so it must not be
	// OR'd into the mask above: otherwise O_DIRECTORY alone (e.g. List/open
	// directory reads) would be misclassified as a write.
	tmp := uint64(unix.O_TMPFILE)
	return tmp != 0 && flags&tmp == tmp
}

// writablePathAllowed confines trusted writes to the same subtrees the
// Landlock policy grants to sandbox processes. With the policy explicitly
// disabled (dev opt-out) the whole sandbox root is writable as before.
func writablePathAllowed(p landlock.Policy, rel string) bool {
	if !p.Enabled {
		return true
	}
	abs := path.Clean("/" + rel)
	for _, d := range p.WritableDirs {
		d = path.Clean(d)
		if d == "/" || abs == d || strings.HasPrefix(abs, d+"/") {
			return true
		}
	}
	for _, f := range p.WritableFiles {
		if abs == path.Clean(f) {
			return true
		}
	}
	return false
}

// atomicWrite writes dataFd to a fresh temp file next to req.Path and
// renames it into place, returning an O_PATH fd for the final file. Parent
// directories are resolved with RESOLVE_NO_SYMLINKS so neither path component
// can be redirected by sandbox content.
func (s *supervisor) atomicWrite(req initproto.FileOpenReq, dataFd int) (int, error) {
	if dataFd < 0 {
		return -1, unix.EINVAL
	}
	base := path.Base(req.Path)
	if base == "" || base == "." || base == ".." || base == "/" {
		return -1, unix.EINVAL
	}
	parentRel := path.Dir(req.Path)
	resolve := uint64(unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS)
	parentFD, err := unix.Openat2(s.rootFD, parentRel, &unix.OpenHow{
		Flags:   uint64(unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC),
		Resolve: resolve,
	})
	if err != nil {
		return -1, err
	}
	defer unix.Close(parentFD)
	if err := ensureReplaceable(parentFD, base); err != nil {
		return -1, err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return -1, err
	}
	tmp := ".airlock-tmp-" + hex.EncodeToString(rnd[:])
	mode := req.Mode & 0o7777
	if mode == 0 {
		mode = 0o644
	}
	beneath := uint64(unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS)
	tmpFD, err := unix.Openat2(parentFD, tmp, &unix.OpenHow{
		Flags:   uint64(unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC | unix.O_NOFOLLOW),
		Mode:    uint64(mode),
		Resolve: beneath,
	})
	if err != nil {
		return -1, err
	}
	cleanupTmp := func() {
		_ = unix.Close(tmpFD)
		tmpFD = -1
		_ = unix.Unlinkat(parentFD, tmp, 0)
	}
	if err := copyFdAll(dataFd, tmpFD); err != nil {
		cleanupTmp()
		return -1, err
	}
	if err := unix.Fsync(tmpFD); err != nil {
		cleanupTmp()
		return -1, err
	}
	if err := unix.Fchmod(tmpFD, mode); err != nil {
		cleanupTmp()
		return -1, err
	}
	if err := unix.Close(tmpFD); err != nil {
		_ = unix.Unlinkat(parentFD, tmp, 0)
		return -1, err
	}
	tmpFD = -1
	if err := unix.Renameat2(parentFD, tmp, parentFD, base, 0); err != nil {
		_ = unix.Unlinkat(parentFD, tmp, 0)
		return -1, err
	}
	_ = unix.Fsync(parentFD)
	return unix.Openat2(parentFD, base, &unix.OpenHow{
		Flags:   uint64(unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW),
		Resolve: beneath,
	})
}

// ensureReplaceable rejects replacing directories, symlinks (NO_SYMLINKS
// semantics) or special files while allowing a new or existing regular file.
func ensureReplaceable(parentFD int, base string) error {
	var st unix.Stat_t
	err := unix.Fstatat(parentFD, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		return nil
	case unix.S_IFLNK:
		return unix.ELOOP
	case unix.S_IFDIR:
		return unix.EISDIR
	default:
		return unix.EACCES
	}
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
