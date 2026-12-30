//go:build linux

// Package diskquota provides a hard disk limit for each sandbox's writable
// overlay upper layer. Supported modes:
//
//   - loop: a fixed-size ext4 image attached to a loop device and mounted at
//     <sandbox>/disk; upper/ and work/ live inside it, so writes hit ENOSPC at
//     the image size.
//   - tmpfs: a size-limited tmpfs mounted at <sandbox>/disk; upper/ and work/
//     live inside it. Pages are charged to the writing process's memory cgroup.
//
// In both modes upperdir and workdir are on the same filesystem as required
// by overlayfs.
package diskquota

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	ModeLoop  = "loop"
	ModeTmpfs = "tmpfs"
)

// ErrUnavailable indicates that the requested mode is not usable on this host
// (e.g. no loop devices or mkfs.ext4 missing).
var ErrUnavailable = errors.New("diskquota: mode unavailable")

// Config describes how to prepare one sandbox disk.
type Config struct {
	Mode     string
	Dir      string // mountpoint, e.g. <sandbox>/disk
	Image    string // loop image path, e.g. <sandbox>/disk.img
	SizeByte int64
	UID      int
	GID      int
}

// Volume is a prepared per-sandbox disk.
type Volume struct {
	Mode   string
	Dir    string
	Upper  string
	Work   string
	Device string
	Image  string
	active bool
}

// Prepare creates and mounts the hard-limited disk and returns the actual
// upper/work paths to pass to overlayfs.
func Prepare(cfg Config) (*Volume, error) {
	if cfg.Dir == "" {
		return nil, errors.New("diskquota: empty dir")
	}
	if cfg.SizeByte <= 0 {
		return nil, errors.New("diskquota: size must be positive")
	}
	mode := cfg.Mode
	if mode == "" {
		mode = ModeLoop
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	v := &Volume{Mode: mode, Dir: cfg.Dir}
	switch mode {
	case ModeLoop:
		if err := v.setupLoop(cfg); err != nil {
			return nil, err
		}
	case ModeTmpfs:
		if err := v.setupTmpfs(cfg); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("diskquota: unsupported mode %q", mode)
	}
	v.active = true
	v.Upper = filepath.Join(cfg.Dir, "upper")
	v.Work = filepath.Join(cfg.Dir, "work")
	return v, nil
}

func (v *Volume) setupTmpfs(cfg Config) error {
	opts := fmt.Sprintf("size=%s,mode=0700", strconv.FormatInt(cfg.SizeByte, 10))
	if err := unix.Mount("tmpfs", cfg.Dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, opts); err != nil {
		return fmt.Errorf("%w: mount tmpfs: %v", ErrUnavailable, err)
	}
	// The tmpfs root is created owned by the host mounter (root, mode 0700
	// from the mount option). Hand it to the sandbox uid so __init (mapped to
	// that host uid) can traverse the disk and manage upper/.
	if err := os.Chown(cfg.Dir, cfg.UID, cfg.GID); err != nil {
		_ = unix.Unmount(cfg.Dir, unix.MNT_DETACH)
		return fmt.Errorf("diskquota: chown tmpfs root: %w", err)
	}
	if err := v.makeUpperWork(cfg); err != nil {
		_ = unix.Unmount(cfg.Dir, unix.MNT_DETACH)
		return err
	}
	return nil
}

func (v *Volume) setupLoop(cfg Config) error {
	mkfs, err := exec.LookPath("mkfs.ext4")
	if err != nil {
		return fmt.Errorf("%w: mkfs.ext4 not found", ErrUnavailable)
	}
	if _, err := os.Stat("/dev/loop-control"); err != nil {
		return fmt.Errorf("%w: /dev/loop-control: %v", ErrUnavailable, err)
	}
	img := cfg.Image
	if img == "" {
		img = filepath.Join(filepath.Dir(cfg.Dir), "disk.img")
	}
	// Create sparse image of exactly SizeByte.
	f, err := os.OpenFile(img, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("diskquota: create image: %w", err)
	}
	if err := f.Truncate(cfg.SizeByte); err != nil {
		f.Close()
		os.Remove(img)
		return fmt.Errorf("diskquota: size image: %w", err)
	}
	f.Close()

	// Format the image. The image file is regular host storage, offline of the
	// sandbox; only the mounted filesystem is exposed.
	cmd := exec.Command(mkfs, "-F", "-q", "-E", "lazy_itable_init=1,lazy_journal_init=1", img)
	if out, err := cmd.CombinedOutput(); err != nil {
		os.Remove(img)
		return fmt.Errorf("%w: mkfs.ext4: %v: %s", ErrUnavailable, err, string(out))
	}

	dev, loopFD, err := attachLoop(img)
	if err != nil {
		os.Remove(img)
		return err
	}
	if err := unix.Mount(dev, cfg.Dir, "ext4", unix.MS_NOSUID|unix.MS_NODEV, ""); err != nil {
		// Closing the loop fd with LO_FLAGS_AUTOCLEAR detaches the device.
		_ = unix.Close(loopFD)
		os.Remove(img)
		return fmt.Errorf("%w: mount %s on %s: %v", ErrUnavailable, dev, cfg.Dir, err)
	}
	// The mount now holds a reference; closing our fd keeps the loop device
	// attached until unmount, at which point AUTOCLEAR releases it.
	_ = unix.Close(loopFD)
	if err := v.makeUpperWork(cfg); err != nil {
		_ = unix.Unmount(cfg.Dir, unix.MNT_DETACH)
		os.Remove(img)
		return err
	}
	v.Device = dev
	v.Image = img
	return nil
}

func (v *Volume) makeUpperWork(cfg Config) error {
	upper := filepath.Join(cfg.Dir, "upper")
	work := filepath.Join(cfg.Dir, "work")
	for _, d := range []string{upper, work} {
		if err := os.Mkdir(d, 0o700); err != nil && !os.IsExist(err) {
			return fmt.Errorf("diskquota: mkdir %s: %w", d, err)
		}
		if err := os.Chown(d, cfg.UID, cfg.GID); err != nil {
			return fmt.Errorf("diskquota: chown %s: %w", d, err)
		}
	}
	return nil
}

// Close unmounts the disk and releases the loop image. It is idempotent.
func (v *Volume) Close() error {
	if v == nil || !v.active {
		return nil
	}
	v.active = false
	var firstErr error
	// Prefer a synchronous unmount so the loop device is released immediately;
	// fall back to a lazy detach only if something still references the mount.
	if err := unix.Unmount(v.Dir, 0); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
		if errors.Is(err, unix.EBUSY) {
			if err2 := unix.Unmount(v.Dir, unix.MNT_DETACH); err2 != nil && !errors.Is(err2, unix.EINVAL) && !errors.Is(err2, unix.ENOENT) {
				firstErr = fmt.Errorf("diskquota: unmount %s: %w", v.Dir, err2)
			}
		} else {
			firstErr = fmt.Errorf("diskquota: unmount %s: %w", v.Dir, err)
		}
	}
	if v.Mode == ModeLoop {
		if v.Image != "" {
			if err := os.Remove(v.Image); err != nil && !os.IsNotExist(err) && firstErr == nil {
				firstErr = fmt.Errorf("diskquota: remove image: %w", err)
			}
		}
	}
	// The mount point directory itself is removed by the sandbox dir cleanup;
	// try here too when empty.
	_ = os.Remove(v.Dir)
	return firstErr
}

// loopMu serialises LOOP_CTL_GET_FREE + LOOP_SET_FD so concurrent sandbox
// creations cannot pick the same free loop device.
var loopMu sync.Mutex

// attachLoop attaches image to a free loop device with LO_FLAGS_AUTOCLEAR and
// returns the device path and the still-open loop fd. The caller closes the
// fd after mounting (or on failure, which auto-detaches the device).
func attachLoop(image string) (string, int, error) {
	loopMu.Lock()
	defer loopMu.Unlock()
	ctl, err := unix.Open("/dev/loop-control", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", -1, fmt.Errorf("%w: open loop-control: %v", ErrUnavailable, err)
	}
	defer unix.Close(ctl)
	// LOOP_CTL_GET_FREE returns the free loop number as the syscall return
	// value (its argument is ignored, so IoctlGetInt would not work here).
	r0, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(ctl), unix.LOOP_CTL_GET_FREE, 0)
	if errno != 0 {
		return "", -1, fmt.Errorf("%w: LOOP_CTL_GET_FREE: %v", ErrUnavailable, errno)
	}
	n := int(r0)
	if n < 0 {
		return "", -1, fmt.Errorf("%w: LOOP_CTL_GET_FREE returned %d", ErrUnavailable, n)
	}
	dev := fmt.Sprintf("/dev/loop%d", n)
	loopFD, err := unix.Open(dev, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", -1, fmt.Errorf("%w: open %s: %v", ErrUnavailable, dev, err)
	}
	imgFD, err := unix.Open(image, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		unix.Close(loopFD)
		return "", -1, fmt.Errorf("diskquota: open image: %w", err)
	}
	defer unix.Close(imgFD)
	if err := unix.IoctlSetInt(loopFD, unix.LOOP_SET_FD, imgFD); err != nil {
		unix.Close(loopFD)
		return "", -1, fmt.Errorf("%w: LOOP_SET_FD on %s: %v", ErrUnavailable, dev, err)
	}
	info := &unix.LoopInfo64{Flags: unix.LO_FLAGS_AUTOCLEAR}
	copy(info.File_name[:], image)
	if err := unix.IoctlLoopSetStatus64(loopFD, info); err != nil {
		_ = unix.IoctlSetInt(loopFD, unix.LOOP_CLR_FD, 0)
		unix.Close(loopFD)
		return "", -1, fmt.Errorf("%w: LOOP_SET_STATUS64 on %s: %v", ErrUnavailable, dev, err)
	}
	return dev, loopFD, nil
}
