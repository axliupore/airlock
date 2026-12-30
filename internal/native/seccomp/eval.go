package seccomp

import (
	"encoding/binary"
	"fmt"
)

// Data mirrors struct seccomp_data for userspace verification of filters.
type Data struct {
	Nr   uint32
	Arch uint32
	Args [6]uint64
}

// Evaluate executes a compiled filter in userspace and returns the seccomp
// return action. It is used by unit tests as a decision-table oracle.
func Evaluate(ins []Insn, data Data) (uint32, error) {
	var raw [64]byte
	binary.LittleEndian.PutUint32(raw[offNr:], data.Nr)
	binary.LittleEndian.PutUint32(raw[offArch:], data.Arch)
	for i := 0; i < 6; i++ {
		binary.LittleEndian.PutUint64(raw[offArgs+i*8:], data.Args[i])
	}

	var a uint32
	pc := 0
	for steps := 0; steps < 2*maxBPFInsns; steps++ {
		if pc < 0 || pc >= len(ins) {
			return 0, fmt.Errorf("seccomp evaluator: pc %d out of range (%d instructions)", pc, len(ins))
		}
		in := ins[pc]
		switch in.Code {
		case bpfLD | bpfW | bpfABS:
			if int(in.K)+4 > len(raw) {
				return 0, fmt.Errorf("seccomp evaluator: load offset %d out of range", in.K)
			}
			a = binary.LittleEndian.Uint32(raw[in.K : in.K+4])
			pc++
		case bpfJMP | bpfJEQ | bpfK:
			if a == in.K {
				pc += 1 + int(in.Jt)
			} else {
				pc += 1 + int(in.Jf)
			}
		case bpfJMP | bpfJSET | bpfK:
			if a&in.K != 0 {
				pc += 1 + int(in.Jt)
			} else {
				pc += 1 + int(in.Jf)
			}
		case 0x04 | 0x50 | bpfK: // ALU|AND|K
			a &= in.K
			pc++
		case bpfRET | bpfK:
			return in.K, nil
		default:
			return 0, fmt.Errorf("seccomp evaluator: unsupported opcode 0x%x at pc %d", in.Code, pc)
		}
	}
	return 0, fmt.Errorf("seccomp evaluator: instruction budget exceeded")
}
