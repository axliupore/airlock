//go:build linux

package seccomp

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// NativeArch returns the syscall ABI of the running process.
func NativeArch() Arch {
	a, err := ArchByName(runtime.GOARCH)
	if err != nil {
		panic(err)
	}
	return a
}

// CompileNative compiles p for the running architecture.
func CompileNative(p Profile) ([]Insn, error) {
	return Compile(p, NativeArch())
}

// ToSockFilters converts portable instructions to kernel sock_filter structs.
func ToSockFilters(ins []Insn) []unix.SockFilter {
	out := make([]unix.SockFilter, len(ins))
	for i, in := range ins {
		out[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	return out
}

// SetNoNewPrivs sets PR_SET_NO_NEW_PRIVS, a prerequisite for seccomp and Landlock.
func SetNoNewPrivs() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	return nil
}

// InstallFilter installs a compiled filter on all threads using TSYNC.
// The caller must have already set no_new_privs.
func InstallFilter(ins []Insn) error {
	if len(ins) == 0 {
		return fmt.Errorf("seccomp: empty filter")
	}
	filters := ToSockFilters(ins)
	prog := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP,
		uintptr(unix.SECCOMP_SET_MODE_FILTER),
		uintptr(unix.SECCOMP_FILTER_FLAG_TSYNC),
		uintptr(unsafe.Pointer(&prog)),
	)
	if errno != 0 {
		return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER, TSYNC): %w", errno)
	}
	// Keep the backing array alive until the syscall returns.
	runtime.KeepAlive(filters)
	runtime.KeepAlive(prog)
	return nil
}

// Install compiles profile for the native arch and installs it with TSYNC.
func Install(p Profile) error {
	ins, err := CompileNative(p)
	if err != nil {
		return err
	}
	return InstallFilter(ins)
}
