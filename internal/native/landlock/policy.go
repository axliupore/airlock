// Package landlock wraps the write-focused Landlock policy used by the exec
// shim. Reads stay unrestricted; writes are denied unless the path is listed
// in the policy. Landlock is a second line of defence on top of the rootfs
// and seccomp. Enforcement is strict: a kernel without Landlock ABI >= 3 is an
// error unless the operator explicitly disables the policy.
package landlock

import "errors"

// RequiredABI is the minimum Landlock ABI that supports every right this
// policy relies on. ABI v2 added REFER (cross-directory link/rename) and ABI
// v3 added TRUNCATE; earlier kernels would silently leave those operations
// unrestricted, so they are rejected instead of downgraded.
const RequiredABI = 3

// ErrUnsupported means the kernel does not provide the Landlock rights the
// policy relies on (ABI < RequiredABI). Policy-enabled execs fail closed on
// this error; the worker refuses to start the sandbox.
var ErrUnsupported = errors.New("landlock: not supported by kernel")

// Policy is the serialisable Landlock rule set for a template/exec.
type Policy struct {
	Enabled       bool     `json:"enabled"`
	WritableDirs  []string `json:"writable_dirs,omitempty"`
	WritableFiles []string `json:"writable_files,omitempty"`
	// ReadOnlyDirs documents the paths kept read-only. Because only write
	// class rights (plus REFER/TRUNCATE) are handled, reads stay unrestricted
	// and informational read paths do not need rules.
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
