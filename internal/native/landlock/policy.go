// Package landlock wraps the write-focused Landlock policy used by the exec
// shim. Reads stay unrestricted; writes are denied unless the path is listed
// in the policy. Landlock is a second line of defence on top of the rootfs
// and seccomp.
package landlock

import "errors"

// ErrUnsupported means the kernel does not provide Landlock (ABI < 1). The
// shim degrades by skipping enforcement and reports
// airlock_landlock_enabled=0 through init_ready warnings.
var ErrUnsupported = errors.New("landlock: not supported by kernel")

// Policy is the serialisable Landlock rule set for a template/exec.
type Policy struct {
	Enabled       bool     `json:"enabled"`
	WritableDirs  []string `json:"writable_dirs,omitempty"`
	WritableFiles []string `json:"writable_files,omitempty"`
	// ReadOnlyDirs documents the paths kept read-only. Because only write
	// class rights are handled, informational read paths do not need rules.
	ReadOnlyDirs []string `json:"read_only_dirs,omitempty"`
}

// DefaultPolicy matches DESIGN 4.5: restrict write-class rights only, allow
// writes under /workspace, /tmp and /dev/shm plus the essential devices.
func DefaultPolicy() Policy {
	return Policy{
		Enabled:       true,
		WritableDirs:  []string{"/workspace", "/tmp", "/dev/shm"},
		WritableFiles: []string{"/dev/null", "/dev/zero", "/dev/tty"},
		ReadOnlyDirs: []string{
			"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys", "/dev",
		},
	}
}
