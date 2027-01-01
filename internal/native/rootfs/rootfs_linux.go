//go:build linux

// Package rootfs prepares an overlay root filesystem inside the sandbox's
// mount namespace and pivots into it. Everything here runs inside __init
// after the new user/mount/pid namespaces have been created.
package rootfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Config is the subset of init configuration needed for mount setup.
type Config struct {
	Lower             []string
	Upper             string
	Work              string
	Merged            string
	ShimPath          string
	OverlayPreMounted bool
	Hostname          string
	DevShmSizeBytes   int64
	DefaultUID        uint32
	DefaultGID        uint32
	MaskPaths         []string
	// AllowDegradedMounts explicitly accepts failed hardening remounts
	// (device/shim read-only, /proc masking). Default false = fail closed.
	AllowDegradedMounts bool
}

var deviceNames = []string{"null", "zero", "full", "random", "urandom", "tty"}

// PrepareUpper creates the overlay upper directories that need to be owned
// by the sandbox uid (workspace, root) so the in-userns root can write them.
// baseUID/baseGID own structural directories; userUID/userGID own /workspace
// and /root. In init mode the ids are container ids; in worker pre-mount mode
// they are host ids.
func PrepareUpper(upper string, baseUID, baseGID, userUID, userGID int) error {
	dirs := []struct {
		rel  string
		mode os.FileMode
		user bool
	}{
		{"workspace", 0o755, true},
		{"tmp", os.ModeSticky | 0o777, false},
		// /var/tmp is DAC-writable by design but not in the Landlock writable
		// allow-list, which makes it a useful Landlock enforcement probe.
		{"var", 0o755, false},
		{"var/tmp", os.ModeSticky | 0o777, false},
		{"root", 0o700, true},
		{"dev", 0o755, false},
		{"dev/shm", 0o755, false},
		{"proc", 0o555, false},
		{"sys", 0o555, false},
		{"sys/devices", 0o555, false},
		{"sys/devices/system", 0o555, false},
		{"sys/devices/system/cpu", 0o555, false},
		{".airlock", 0o755, false},
		{".airlock/bin", 0o755, false},
		{".airlock/empty", 0o555, false},
	}
	for _, d := range dirs {
		p := filepath.Join(upper, d.rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			return fmt.Errorf("rootfs: mkdir %s: %w", p, err)
		}
		uid, gid := baseUID, baseGID
		if d.user {
			uid, gid = userUID, userGID
		}
		if err := os.Chown(p, uid, gid); err != nil {
			return fmt.Errorf("rootfs: chown %s: %w", p, err)
		}
		if err := os.Chmod(p, d.mode); err != nil {
			return fmt.Errorf("rootfs: chmod %s: %w", p, err)
		}
	}
	return nil
}

// MountHostOverlay mounts an overlay in the worker's host mount namespace.
// Used by the fallback mode where the worker pre-mounts the overlay instead
// of __init doing it inside the user namespace.
func MountHostOverlay(lower []string, upper, work, merged string) error {
	if err := os.MkdirAll(merged, 0o755); err != nil {
		return err
	}
	opts, err := overlayOptions(lower, upper, work, false)
	if err != nil {
		return err
	}
	return unix.Mount("overlay", merged, "overlay", unix.MS_NOSUID|unix.MS_NODEV, opts)
}

// UnmountHostOverlay detaches a pre-mounted overlay in the host namespace.
func UnmountHostOverlay(merged string) error {
	return unix.Unmount(merged, unix.MNT_DETACH)
}

func overlayOptions(lower []string, upper, work string, userxattr bool) (string, error) {
	if len(lower) == 0 {
		return "", errors.New("rootfs: no lower layers")
	}
	for _, p := range append(append([]string{}, lower...), upper, work) {
		if strings.ContainsAny(p, ",:") {
			return "", fmt.Errorf("rootfs: path %q contains unsupported overlay option character", p)
		}
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s",
		strings.Join(lower, ":"), upper, work)
	if userxattr {
		opts += ",userxattr"
	}
	return opts, nil
}

// Setup prepares the mounts in the caller's fresh mount namespace and pivots
// into the sandbox root. It returns non-fatal warnings on success.
func Setup(cfg Config) (warnings []string, err error) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return nil, fmt.Errorf("rootfs: make mounts private: %w", err)
	}

	if !cfg.OverlayPreMounted {
		// Pre-create directories in upper so /workspace, /tmp and /root are
		// owned by the mapped sandbox uid. Lower-layer paths stay owned by the
		// host and are read-only to the sandbox root.
		if err := PrepareUpper(cfg.Upper, 0, 0, int(cfg.DefaultUID), int(cfg.DefaultGID)); err != nil {
			return nil, err
		}
		opts, err := overlayOptions(cfg.Lower, cfg.Upper, cfg.Work, true)
		if err != nil {
			return nil, err
		}
		if err := unix.Mount("overlay", cfg.Merged, "overlay", unix.MS_NOSUID|unix.MS_NODEV, opts); err != nil {
			return nil, fmt.Errorf("rootfs: mount overlay (userxattr) at %s: %w; fallback: use worker pre-mount mode", cfg.Merged, err)
		}
	}

	merged := cfg.Merged
	// Clean device nodes shipped in the template layer.
	if err := sanitizeDev(filepath.Join(merged, "dev")); err != nil {
		return nil, err
	}

	// Bind host devices before pivot_root (host /dev is invisible afterwards).
	for _, name := range deviceNames {
		src := filepath.Join("/dev", name)
		if _, err := os.Stat(src); err != nil {
			warnings = append(warnings, fmt.Sprintf("device %s unavailable: %v", src, err))
			continue
		}
		dst := filepath.Join(merged, "dev", name)
		if err := ensureRegularFile(dst); err != nil {
			return warnings, err
		}
		if err := bindMount(src, dst, true, cfg.AllowDegradedMounts); err != nil {
			return warnings, fmt.Errorf("rootfs: bind %s -> %s: %w", src, dst, err)
		}
	}

	// Bind the shim binary into the sandbox.
	shimDst := filepath.Join(merged, ".airlock", "bin", "airlock-sandbox")
	if err := ensureRegularFile(shimDst); err != nil {
		return warnings, err
	}
	if err := bindMount(cfg.ShimPath, shimDst, true, cfg.AllowDegradedMounts); err != nil {
		return warnings, fmt.Errorf("rootfs: bind shim %s: %w", cfg.ShimPath, err)
	}

	// Read-only /sys subset that libraries commonly inspect.
	hostCPU := "/sys/devices/system/cpu"
	if _, err := os.Stat(hostCPU); err == nil {
		dst := filepath.Join(merged, "sys", "devices", "system", "cpu")
		if _, err := os.Stat(dst); err == nil {
			if err := bindMount(hostCPU, dst, true, cfg.AllowDegradedMounts); err != nil {
				warnings = append(warnings, fmt.Sprintf("bind %s: %v", hostCPU, err))
			}
		}
	}

	// Mount /proc and /dev/shm *before* pivot_root: on Linux, mounting a fresh
	// procfs inside a user namespace after pivot_root fails with EPERM, while
	// mounting it onto merged/proc before the pivot works and remains at
	// /proc afterwards.
	if err := unix.Mount("proc", filepath.Join(merged, "proc"), "proc",
		unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return warnings, fmt.Errorf("rootfs: mount /proc: %w", err)
	}
	shmSize := cfg.DevShmSizeBytes
	if shmSize <= 0 {
		shmSize = 64 << 20
	}
	if err := unix.Mount("tmpfs", filepath.Join(merged, "dev", "shm"), "tmpfs",
		unix.MS_NOSUID|unix.MS_NODEV, fmt.Sprintf("size=%d,mode=1777", shmSize)); err != nil {
		return warnings, fmt.Errorf("rootfs: mount /dev/shm: %w", err)
	}

	if cfg.OverlayPreMounted {
		// The overlay was mounted by the worker in the host userns and
		// inherited into this less-privileged mount namespace, where it is
		// MNT_LOCKED; pivot_root(2) rejects locked mounts with EINVAL. Switch
		// root with chroot(2) instead: the old root becomes unreachable (init
		// keeps no host path fds and execs are seccomp/caps-restricted), and
		// the mount namespace dies with init.
		if err := unix.Chroot(merged); err != nil {
			return warnings, fmt.Errorf("rootfs: chroot merged (pre-mounted overlay): %w", err)
		}
		if err := unix.Chdir("/"); err != nil {
			return warnings, fmt.Errorf("rootfs: chdir /: %w", err)
		}
	} else {
		// pivot_root(".", ".") then detach the old root.
		if err := unix.Chdir(merged); err != nil {
			return warnings, fmt.Errorf("rootfs: chdir merged: %w", err)
		}
		if err := unix.PivotRoot(".", "."); err != nil {
			return warnings, fmt.Errorf("rootfs: pivot_root: %w", err)
		}
		if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
			return warnings, fmt.Errorf("rootfs: detach old root: %w", err)
		}
		if err := unix.Chdir("/"); err != nil {
			return warnings, fmt.Errorf("rootfs: chdir /: %w", err)
		}
	}

	// Mask sensitive /proc entries and make /proc/sys read-only.
	for _, p := range cfg.MaskPaths {
		w, merr := maskPath(p, cfg.AllowDegradedMounts)
		if merr != nil {
			return warnings, merr
		}
		if w != "" {
			warnings = append(warnings, w)
		}
	}
	w, sysErr := roBindSelf("/proc/sys", cfg.AllowDegradedMounts)
	if sysErr != nil {
		return warnings, sysErr
	}
	if w != "" {
		warnings = append(warnings, w)
	}

	hostname := cfg.Hostname
	if hostname == "" {
		hostname = "sandbox"
	}
	if err := unix.Sethostname([]byte(hostname)); err != nil {
		return warnings, fmt.Errorf("rootfs: sethostname: %w", err)
	}
	return warnings, nil
}

func sanitizeDev(devDir string) error {
	entries, err := os.ReadDir(devDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("rootfs: read %s: %w", devDir, err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		mode := info.Mode()
		if mode.IsDir() {
			continue
		}
		if mode&os.ModeSymlink != 0 && !isDeviceName(e.Name()) {
			continue // keep /dev/fd, /dev/stdin, ...
		}
		if mode&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket) != 0 || isDeviceName(e.Name()) || mode.IsRegular() {
			_ = os.Remove(filepath.Join(devDir, e.Name()))
		}
	}
	return nil
}

func isDeviceName(n string) bool {
	for _, d := range deviceNames {
		if n == d {
			return true
		}
	}
	return false
}

// ensureRegularFile makes path safe to use as a bind-mount target: it must be
// a regular file inside the merged root, never a symlink escaping it.
func ensureRegularFile(path string) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().IsRegular() {
			return nil
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("rootfs: replace %s: %w", path, err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("rootfs: create mount target %s: %w", path, err)
	}
	return f.Close()
}

func bindMount(src, dst string, readOnly, allowDegraded bool) error {
	if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	if !readOnly {
		return nil
	}
	if err := makeMountReadOnly(dst, false); err != nil {
		if allowDegraded {
			return nil
		}
		return fmt.Errorf("read-only remount failed: %w", err)
	}
	return nil
}

// makeMountReadOnly flips a bind mount read-only. In a user namespace created
// with clone(CLONE_NEWUSER|CLONE_NEWNS), the legacy
// MS_REMOUNT|MS_BIND|MS_RDONLY call frequently returns EPERM even though the
// namespace owns the bind mount; mount_setattr(2) works there. Try mount_setattr
// first and fall back to the legacy remount for older kernels.
func makeMountReadOnly(path string, recursive bool) error {
	flags := uint(0)
	if recursive {
		flags |= unix.AT_RECURSIVE
	}
	attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}
	setattrErr := unix.MountSetattr(unix.AT_FDCWD, path, flags, attr)
	if setattrErr == nil {
		return nil
	}
	if err := unix.Mount("", path, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
		return fmt.Errorf("mount_setattr: %v; remount: %w", setattrErr, err)
	}
	return nil
}

func maskPath(path string, allowDegraded bool) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", nil // path absent in this kernel's procfs
	}
	if fi.IsDir() {
		// Overlay with an empty read-only directory.
		empty := "/.airlock/empty"
		if err := unix.Mount(empty, path, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			if allowDegraded {
				return fmt.Sprintf("mask dir %s: %v", path, err), nil
			}
			return "", fmt.Errorf("rootfs: mask dir %s: %w", path, err)
		}
		if err := makeMountReadOnly(path, false); err != nil {
			if !allowDegraded {
				return "", fmt.Errorf("rootfs: mask dir %s readonly: %w", path, err)
			}
			return fmt.Sprintf("mask dir %s readonly: %v", path, err), nil
		}
		return "", nil
	}
	if err := unix.Mount("/dev/null", path, "", unix.MS_BIND, ""); err != nil {
		if allowDegraded {
			return fmt.Sprintf("mask file %s: %v", path, err), nil
		}
		return "", fmt.Errorf("rootfs: mask file %s: %w", path, err)
	}
	if err := makeMountReadOnly(path, false); err != nil {
		if !allowDegraded {
			return "", fmt.Errorf("rootfs: mask file %s readonly: %w", path, err)
		}
		return fmt.Sprintf("mask file %s readonly: %v", path, err), nil
	}
	return "", nil
}

func roBindSelf(path string, allowDegraded bool) (string, error) {
	if _, err := os.Stat(path); err != nil {
		return "", nil
	}
	if err := unix.Mount(path, path, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		if allowDegraded {
			return fmt.Sprintf("ro-bind %s: %v", path, err), nil
		}
		return "", fmt.Errorf("rootfs: ro-bind %s: %w", path, err)
	}
	if err := makeMountReadOnly(path, true); err != nil {
		if allowDegraded {
			return fmt.Sprintf("remount ro %s: %v", path, err), nil
		}
		return "", fmt.Errorf("rootfs: remount ro %s: %w", path, err)
	}
	return "", nil
}
