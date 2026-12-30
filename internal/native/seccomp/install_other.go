//go:build !linux

package seccomp

import (
	"fmt"
	"runtime"
)

// NativeArch returns the syscall ABI name for the running process.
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

// SetNoNewPrivs is a stub outside Linux.
func SetNoNewPrivs() error {
	return fmt.Errorf("seccomp: only supported on Linux")
}

// InstallFilter is a stub outside Linux.
func InstallFilter(ins []Insn) error {
	return fmt.Errorf("seccomp: only supported on Linux")
}

// Install is a stub outside Linux.
func Install(p Profile) error {
	return fmt.Errorf("seccomp: only supported on Linux")
}
