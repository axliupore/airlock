package seccomp

import (
	"fmt"
	"sort"
	"strings"
)

const maxBPFInsns = 4096

// Compile compiles a profile into a classic-BPF program for the target arch.
//
// Layout:
//
//	load arch; mismatch -> KILL_PROCESS
//	load nr;   (x86_64) x32 bit -> KILL_PROCESS
//	per-syscall rules (direct or argument-filtered)
//	default action
func Compile(p Profile, arch Arch) ([]Insn, error) {
	cp, names, err := p.Normalized()
	if err != nil {
		return nil, err
	}
	defaultAct, _ := ParseAction(cp.DefaultAction)
	af := cp.ArgFilters

	filtersEnabled := map[string]bool{
		"clone":  af.CloneNamespaces != nil && *af.CloneNamespaces,
		"ioctl":  af.IoctlTIOCSTI != nil && *af.IoctlTIOCSTI,
		"socket": af.SocketDomains != nil && af.SocketTypes != nil,
	}

	explicit := make(map[string]string, len(cp.Rules))
	for _, n := range names {
		explicit[normalizeSyscallName(n)] = cp.Rules[n]
	}

	direct := make(map[uint32]uint32)
	filtered := make(map[uint32][]Insn)

	addDirect := func(name, actStr string) error {
		nr, ok := arch.Syscalls[name]
		if !ok {
			return nil // syscall absent on this arch
		}
		if _, dup := direct[nr]; dup {
			return nil
		}
		act, err := ParseAction(actStr)
		if err != nil {
			return err
		}
		direct[nr] = act
		return nil
	}

	for _, name := range names {
		norm := normalizeSyscallName(name)
		actStr := cp.Rules[name]
		act, _ := ParseAction(actStr)
		if filtersEnabled[norm] && act == RetAllow {
			// Emitted below as an argument-filtered rule.
			continue
		}
		if err := addDirect(norm, actStr); err != nil {
			return nil, err
		}
	}

	// clone3 takes a pointer to aCloneArgs struct, which seccomp BPF cannot
	// inspect. If namespace cloning is filtered on clone(), clone3 must not
	// remain allowed (otherwise modern glibc could clone new namespaces
	// through clone3). Force ENOSYS so libc falls back to the filtered clone.
	if filtersEnabled["clone"] {
		if nr, ok := arch.Syscalls["clone3"]; ok {
			act, dup := direct[nr]
			if !dup {
				act = defaultAct
			}
			if act == RetAllow {
				direct[nr] = Errno(38) // ENOSYS
			}
		}
	}

	// Argument-filtered rules: explicit `allow` rules, plus implicit allow in
	// deny mode when the default action itself is ALLOW.
	for _, name := range []string{"clone", "ioctl", "socket"} {
		if !filtersEnabled[name] {
			continue
		}
		nr, ok := arch.Syscalls[name]
		if !ok {
			continue
		}
		actStr, hasExplicit := explicit[name]
		if hasExplicit {
			if a, _ := ParseAction(actStr); a != RetAllow {
				continue // direct action already emitted
			}
		} else if defaultAct != RetAllow {
			continue // default action decides; no need to filter
		}
		if _, dup := direct[nr]; dup {
			continue
		}
		var block []Insn
		switch name {
		case "clone":
			block = cloneBlock(RetAllow)
		case "ioctl":
			block = ioctlBlock(RetAllow)
		case "socket":
			domains, err := parseSocketValues(af.SocketDomains, socketDomainValue)
			if err != nil {
				return nil, fmt.Errorf("socket_domains: %w", err)
			}
			types, err := parseSocketValues(af.SocketTypes, socketTypeValue)
			if err != nil {
				return nil, fmt.Errorf("socket_types: %w", err)
			}
			block = socketBlock(domains, types, RetAllow)
		}
		if len(block) > 255 {
			return nil, fmt.Errorf("argument filter for %s is too long (%d instructions)", name, len(block))
		}
		filtered[nr] = block
	}

	// Prologue.
	var ins []Insn
	ins = append(ins, LDW(offArch))
	ins = append(ins, JEQ(arch.AuditArch, 1, 0))
	ins = append(ins, RET(RetKillProcess))
	ins = append(ins, LDW(offNr))
	if arch.HasX32Bit {
		ins = append(ins, JSET(x32SyscallBit, 0, 1))
		ins = append(ins, RET(RetKillProcess))
	}

	// Deterministic order: all rule nrs sorted.
	nrs := make([]uint32, 0, len(direct)+len(filtered))
	for nr := range direct {
		nrs = append(nrs, nr)
	}
	for nr := range filtered {
		nrs = append(nrs, nr)
	}
	sort.Slice(nrs, func(i, j int) bool { return nrs[i] < nrs[j] })

	for _, nr := range nrs {
		if act, ok := direct[nr]; ok {
			ins = append(ins, JEQ(nr, 0, 1))
			ins = append(ins, RET(act))
			continue
		}
		block := filtered[nr]
		// If not equal, skip the whole block: 1 + len(block).
		ins = append(ins, JEQ(nr, 0, uint8(len(block))))
		ins = append(ins, block...)
	}
	ins = append(ins, RET(defaultAct))

	if len(ins) > maxBPFInsns {
		return nil, fmt.Errorf("seccomp program too large: %d instructions (max %d)", len(ins), maxBPFInsns)
	}
	return ins, nil
}

func normalizeSyscallName(n string) string {
	return strings.ToLower(strings.TrimSpace(n))
}

func parseSocketValues(vals []string, conv func(string) (uint32, bool)) ([]uint32, error) {
	out := make([]uint32, 0, len(vals))
	seen := make(map[uint32]bool)
	for _, v := range vals {
		n, ok := conv(v)
		if !ok {
			return nil, fmt.Errorf("unknown value %q", v)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty list")
	}
	return out, nil
}
