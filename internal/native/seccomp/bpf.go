package seccomp

import "fmt"

// Classic BPF opcodes used by seccomp filters.
const (
	bpfLD   = 0x00
	bpfJMP  = 0x05
	bpfRET  = 0x06
	bpfW    = 0x00
	bpfABS  = 0x20
	bpfJEQ  = 0x10
	bpfJSET = 0x40
	bpfK    = 0x00
)

// Insn is one classic-BPF instruction in a seccomp filter.
// The layout is identical to struct sock_filter and is converted to
// unix.SockFilter in install_linux.go.
type Insn struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// Seccomp return values.
const (
	RetKillThread  uint32 = 0x00000000
	RetKillProcess uint32 = 0x80000000
	RetTrap        uint32 = 0x00030000
	RetErrno       uint32 = 0x00050000
	RetTrace       uint32 = 0x7ff00000
	RetLog         uint32 = 0x7ffc0000
	RetAllow       uint32 = 0x7fff0000
)

// Offsets into struct seccomp_data.
const (
	offNr   = 0
	offArch = 4
	offArgs = 16
)

// Sizes of seccomp_data fields.
const (
	auditArchX86_64  = 0xc000003e
	auditArchAARCH64 = 0xc00000b7
	x32SyscallBit    = 0x40000000
)

// LDW emits BPF_LD|BPF_W|BPF_ABS.
func LDW(offset uint32) Insn { return Insn{Code: bpfLD | bpfW | bpfABS, K: offset} }

// JEQ emits BPF_JMP|BPF_JEQ|BPF_K.
func JEQ(k uint32, jt, jf uint8) Insn {
	return Insn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jt, Jf: jf, K: k}
}

// JSET emits BPF_JMP|BPF_JSET|BPF_K.
func JSET(k uint32, jt, jf uint8) Insn {
	return Insn{Code: bpfJMP | bpfJSET | bpfK, Jt: jt, Jf: jf, K: k}
}

// AND emits BPF_ALU|BPF_AND|BPF_K.
func AND(k uint32) Insn {
	return Insn{Code: 0x04 | 0x50 | bpfK, K: k}
}

// RET emits BPF_RET|BPF_K.
func RET(action uint32) Insn { return Insn{Code: bpfRET | bpfK, K: action} }

// Errno returns the seccomp return value for ERRNO(errno).
func Errno(errno uint32) uint32 { return RetErrno | (errno & 0xffff) }

// ArgOffset returns the offset of the low 32 bits of argument i.
func ArgOffset(i int) uint32 {
	if i < 0 || i > 5 {
		panic(fmt.Sprintf("seccomp: invalid argument index %d", i))
	}
	return offArgs + uint32(i)*8
}

// socketBlock builds the argument filter for socket(domain, type, protocol).
func socketBlock(domains, types []uint32, passAction uint32) []Insn {
	var b []Insn
	emit := func(in Insn) { b = append(b, in) }
	// Domain chain.
	emit(LDW(ArgOffset(0)))
	domainJumps := make([]int, len(domains))
	for i, d := range domains {
		domainJumps[i] = len(b)
		emit(JEQ(d, 0, 0))
	}
	emit(RET(Errno(1))) // EPERM
	typeStart := len(b)
	for i, idx := range domainJumps {
		b[idx].Jt = uint8(typeStart - (idx + 1))
		_ = i
	}
	// Type chain: (type & 0xf) must be in allowed set.
	emit(LDW(ArgOffset(1)))
	emit(AND(0xf))
	typeJumps := make([]int, len(types))
	for i, t := range types {
		typeJumps[i] = len(b)
		emit(JEQ(t, 0, 0))
	}
	emit(RET(Errno(1)))
	passIdx := len(b)
	for _, idx := range typeJumps {
		b[idx].Jt = uint8(passIdx - (idx + 1))
	}
	emit(RET(passAction))
	return b
}

func cloneBlock(passAction uint32) []Insn {
	const cloneNamespaceMask = 0x7e020000 // NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET
	return []Insn{
		LDW(ArgOffset(0)),
		JSET(cloneNamespaceMask, 0, 1),
		RET(Errno(1)), // EPERM
		RET(passAction),
	}
}

func ioctlBlock(passAction uint32) []Insn {
	const tiocsti = 0x5412
	return []Insn{
		LDW(ArgOffset(1)),
		JEQ(tiocsti, 0, 1),
		RET(Errno(1)), // EPERM
		RET(passAction),
	}
}
