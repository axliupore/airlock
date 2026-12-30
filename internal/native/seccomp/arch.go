package seccomp

import "fmt"

// Arch describes one Linux syscall ABI.
type Arch struct {
	Name      string
	AuditArch uint32
	HasX32Bit bool
	Syscalls  map[string]uint32
}

var (
	// ArchAMD64 is the x86_64 syscall ABI.
	ArchAMD64 = Arch{Name: "amd64", AuditArch: auditArchX86_64, HasX32Bit: true, Syscalls: syscallTable_amd64}
	// ArchARM64 is the aarch64 syscall ABI.
	ArchARM64 = Arch{Name: "arm64", AuditArch: auditArchAARCH64, HasX32Bit: false, Syscalls: syscallTable_arm64}
)

// ArchByName resolves a GOARCH-style name.
func ArchByName(name string) (Arch, error) {
	switch name {
	case "amd64", "x86_64":
		return ArchAMD64, nil
	case "arm64", "aarch64":
		return ArchARM64, nil
	default:
		return Arch{}, fmt.Errorf("seccomp: unsupported architecture %q", name)
	}
}

// ArchByAudit resolves a seccomp_data.arch value.
func ArchByAudit(audit uint32) (Arch, bool) {
	switch audit {
	case auditArchX86_64:
		return ArchAMD64, true
	case auditArchAARCH64:
		return ArchARM64, true
	default:
		return Arch{}, false
	}
}
