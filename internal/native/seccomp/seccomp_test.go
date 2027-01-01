package seccomp

import (
	"os"
	"path/filepath"
	"testing"
)

// Linux socket ABI constants (kept local so the decision-table tests also run
// on non-Linux development machines).
const (
	afUnix    = 1
	afInet    = 2
	afInet6   = 10
	afNetlink = 16
	afPacket  = 17
	sockStrm  = 1
	sockDgram = 2
	sockRaw   = 3
	sockSeq   = 5
	sockNB    = 0x800
	sockClo   = 0x80000
)

func evalData(t *testing.T, ins []Insn, arch Arch, name string, args [6]uint64) uint32 {
	t.Helper()
	nr, ok := arch.Syscalls[name]
	if !ok {
		t.Fatalf("arch %s has no syscall %q", arch.Name, name)
	}
	d := Data{Nr: nr, Arch: arch.AuditArch, Args: args}
	act, err := Evaluate(ins, d)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return act
}

func TestDefaultProfileDecisionTable(t *testing.T) {
	prof := DefaultDenyProfile()
	for _, arch := range []Arch{ArchAMD64, ArchARM64} {
		t.Run(arch.Name, func(t *testing.T) {
			ins, err := Compile(prof, arch)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			if len(ins) == 0 || len(ins) > maxBPFInsns {
				t.Fatalf("unexpected program size %d", len(ins))
			}

			// Wrong architecture is killed before looking at the syscall number.
			other := ArchARM64
			if arch.Name == "arm64" {
				other = ArchAMD64
			}
			act, err := Evaluate(ins, Data{Nr: 0, Arch: other.AuditArch})
			if err != nil {
				t.Fatal(err)
			}
			if act != RetKillProcess {
				t.Fatalf("foreign arch action=0x%x, want KILL_PROCESS", act)
			}
			// Unknown arch too.
			act, _ = Evaluate(ins, Data{Nr: 0, Arch: 0xdeadbeef})
			if act != RetKillProcess {
				t.Fatalf("unknown arch action=0x%x, want KILL_PROCESS", act)
			}
			// x32 ABI bit is rejected on amd64.
			if arch.HasX32Bit {
				act, err := Evaluate(ins, Data{Nr: arch.Syscalls["mount"] | x32SyscallBit, Arch: arch.AuditArch})
				if err != nil {
					t.Fatal(err)
				}
				if act != RetKillProcess {
					t.Fatalf("x32 syscall action=0x%x, want KILL_PROCESS", act)
				}
			}

			// Every deny-listed syscall that exists on this arch returns EPERM,
			// except clone3 which must return ENOSYS so libc falls back to clone().
			checked := 0
			for name := range prof.Rules {
				if _, ok := arch.Syscalls[name]; !ok {
					continue
				}
				checked++
				want := Errno(1)
				if name == "clone3" {
					want = Errno(38) // ENOSYS
				}
				if got := evalData(t, ins, arch, name, [6]uint64{}); got != want {
					t.Errorf("%s: action=0x%x, want 0x%x", name, got, want)
				}
			}
			if checked < 30 {
				t.Fatalf("only %d deny syscalls resolved on %s", checked, arch.Name)
			}

			// Everyday syscalls stay allowed.
			for _, name := range []string{"read", "write", "openat", "close", "mmap", "futex", "rt_sigaction", "execve", "exit_group", "wait4", "newfstatat"} {
				if _, ok := arch.Syscalls[name]; !ok {
					continue
				}
				if got := evalData(t, ins, arch, name, [6]uint64{}); got != RetAllow {
					t.Errorf("%s: action=0x%x, want ALLOW", name, got)
				}
			}

			// clone namespace flags are blocked, ordinary clone is allowed.
			nsFlags := []uint64{
				0x00020000, // CLONE_NEWNS
				0x02000000, // CLONE_NEWCGROUP
				0x04000000, // CLONE_NEWUTS
				0x08000000, // CLONE_NEWIPC
				0x10000000, // CLONE_NEWUSER
				0x20000000, // CLONE_NEWPID
				0x40000000, // CLONE_NEWNET
				0x10000000 | 0x20000000 | 0x40000000,
			}
			for _, fl := range nsFlags {
				got := evalData(t, ins, arch, "clone", [6]uint64{fl})
				if got != Errno(1) {
					t.Errorf("clone flags=0x%x action=0x%x, want EPERM", fl, got)
				}
			}
			for _, fl := range []uint64{17 /* SIGCHLD */, 0, 0x00000100 | 17} {
				if got := evalData(t, ins, arch, "clone", [6]uint64{fl}); got != RetAllow {
					t.Errorf("clone flags=0x%x action=0x%x, want ALLOW", fl, got)
				}
			}

			// ioctl(TIOCSTI) is blocked, other ioctls pass.
			if got := evalData(t, ins, arch, "ioctl", [6]uint64{1, 0x5412}); got != Errno(1) {
				t.Errorf("ioctl TIOCSTI action=0x%x, want EPERM", got)
			}
			if got := evalData(t, ins, arch, "ioctl", [6]uint64{1, 0x5401}); got != RetAllow {
				t.Errorf("ioctl TCGETS action=0x%x, want ALLOW", got)
			}

			// socket(domain, type) filtering.
			allowSockets := [][2]uint64{
				{afUnix, sockStrm},
				{afUnix, sockDgram},
				{afInet, sockStrm},
				{afInet, sockDgram},
				{afInet6, sockStrm},
				{afInet6, sockDgram},
				{afInet, sockStrm | sockNB | sockClo},
			}
			for _, st := range allowSockets {
				if got := evalData(t, ins, arch, "socket", [6]uint64{st[0], st[1]}); got != RetAllow {
					t.Errorf("socket(%d,%d) action=0x%x, want ALLOW", st[0], st[1], got)
				}
			}
			denySockets := [][2]uint64{
				{afPacket, sockRaw},
				{afNetlink, sockRaw},
				{afInet, sockRaw},
				{afInet6, sockRaw},
				{afPacket, sockDgram},
				{afUnix, sockSeq},
				{afInet, sockRaw | sockClo},
				{99, sockStrm},
			}
			for _, st := range denySockets {
				if got := evalData(t, ins, arch, "socket", [6]uint64{st[0], st[1]}); got != Errno(1) {
					t.Errorf("socket(%d,%d) action=0x%x, want EPERM", st[0], st[1], got)
				}
			}
		})
	}
}

func TestAllowModeStrictWhitelist(t *testing.T) {
	allowed := []string{"read", "write", "close", "execve", "exit_group", "clone", "ioctl", "socket", "futex", "mmap", "rt_sigaction"}
	prof := AllowProfile(allowed)
	for _, arch := range []Arch{ArchAMD64, ArchARM64} {
		t.Run(arch.Name, func(t *testing.T) {
			ins, err := Compile(prof, arch)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			for _, name := range []string{"read", "write", "close", "execve", "exit_group"} {
				if got := evalData(t, ins, arch, name, [6]uint64{}); got != RetAllow {
					t.Errorf("%s action=0x%x, want ALLOW", name, got)
				}
			}
			// Not whitelisted -> KILL_PROCESS (including deny-list syscalls).
			for _, name := range []string{"mount", "openat", "ptrace", "unshare"} {
				if _, ok := arch.Syscalls[name]; !ok {
					continue
				}
				if got := evalData(t, ins, arch, name, [6]uint64{}); got != RetKillProcess {
					t.Errorf("%s action=0x%x, want KILL_PROCESS", name, got)
				}
			}
			// Argument filters still apply to whitelisted syscalls.
			if got := evalData(t, ins, arch, "clone", [6]uint64{0x10000000}); got != Errno(1) {
				t.Errorf("clone NEWUSER action=0x%x, want EPERM", got)
			}
			if got := evalData(t, ins, arch, "clone", [6]uint64{17}); got != RetAllow {
				t.Errorf("clone SIGCHLD action=0x%x, want ALLOW", got)
			}
			if got := evalData(t, ins, arch, "socket", [6]uint64{afPacket, sockRaw}); got != Errno(1) {
				t.Errorf("AF_PACKET action=0x%x, want EPERM", got)
			}
			if got := evalData(t, ins, arch, "socket", [6]uint64{afInet, sockStrm}); got != RetAllow {
				t.Errorf("AF_INET/STREAM action=0x%x, want ALLOW", got)
			}
		})
	}
}

func TestArgFilterCanBeDisabled(t *testing.T) {
	prof := DefaultDenyProfile()
	f := false
	prof.ArgFilters.CloneNamespaces = &f
	prof.ArgFilters.IoctlTIOCSTI = &f
	prof.ArgFilters.SocketDomains = []string{"unix"}
	prof.ArgFilters.SocketTypes = []string{"stream"}
	// Disabling clone/ioctl filters means default-allow lets them through.
	prof.ArgFilters.CloneNamespaces = &f
	prof.ArgFilters.IoctlTIOCSTI = &f
	ins, err := Compile(prof, ArchAMD64)
	if err != nil {
		t.Fatal(err)
	}
	if got := evalData(t, ins, ArchAMD64, "clone", [6]uint64{0x10000000}); got != RetAllow {
		t.Errorf("clone NEWUSER with filter disabled action=0x%x, want ALLOW", got)
	}
	if got := evalData(t, ins, ArchAMD64, "ioctl", [6]uint64{1, 0x5412}); got != RetAllow {
		t.Errorf("ioctl TIOCSTI with filter disabled action=0x%x, want ALLOW", got)
	}
	// Custom socket allow-list: AF_UNIX/STREAM only.
	if got := evalData(t, ins, ArchAMD64, "socket", [6]uint64{afUnix, sockStrm}); got != RetAllow {
		t.Errorf("AF_UNIX/STREAM action=0x%x, want ALLOW", got)
	}
	if got := evalData(t, ins, ArchAMD64, "socket", [6]uint64{afInet, sockStrm}); got != Errno(1) {
		t.Errorf("AF_INET/STREAM action=0x%x, want EPERM", got)
	}
}

func TestParseActionsAndInvalidProfiles(t *testing.T) {
	cases := []struct {
		in   string
		want uint32
		ok   bool
	}{
		{"allow", RetAllow, true},
		{"kill_process", RetKillProcess, true},
		{"KILL", RetKillProcess, true},
		{"kill_thread", RetKillThread, true},
		{"trap", RetTrap, true},
		{"EPERM", Errno(1), true},
		{"errno:EPERM", Errno(1), true},
		{"errno:ENOSYS", Errno(38), true},
		{"errno:13", Errno(13), true},
		{"bogus", 0, false},
	}
	for _, c := range cases {
		got, err := ParseAction(c.in)
		if c.ok && (err != nil || got != c.want) {
			t.Errorf("ParseAction(%q)=0x%x,%v want 0x%x,nil", c.in, got, err, c.want)
		}
		if !c.ok && err == nil {
			t.Errorf("ParseAction(%q) unexpectedly succeeded", c.in)
		}
	}

	if _, err := LoadProfile([]byte("version: 2\nmode: deny\n")); err == nil {
		t.Error("version 2 profile should fail")
	}
	if _, err := LoadProfile([]byte("mode: bogus\n")); err == nil {
		t.Error("bogus mode should fail")
	}
	if _, err := LoadProfile([]byte("mode: deny\nrules:\n  mount: nonsense\n")); err == nil {
		t.Error("bad action should fail")
	}
	bad := DefaultDenyProfile()
	bad.ArgFilters.SocketDomains = []string{"bogus"}
	if _, err := Compile(bad, ArchAMD64); err == nil {
		t.Error("bad socket domain should fail to compile")
	}
}

func TestTemplateProfileLoads(t *testing.T) {
	path := filepath.Join("..", "..", "..", "templates", "python", "seccomp", "profile.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("template profile not found: %v", err)
	}
	prof, err := LoadProfileFile(path)
	if err != nil {
		t.Fatalf("LoadProfileFile: %v", err)
	}
	if prof.Mode != ModeDeny {
		t.Fatalf("mode=%q, want deny", prof.Mode)
	}
	for _, name := range []string{"mount", "unshare", "ptrace", "io_uring_setup", "open_by_handle_at", "clone3"} {
		if _, ok := prof.Rules[name]; !ok {
			t.Errorf("template profile missing rule for %s", name)
		}
	}
	for _, arch := range []Arch{ArchAMD64, ArchARM64} {
		ins, err := Compile(prof, arch)
		if err != nil {
			t.Fatalf("compile %s: %v", arch.Name, err)
		}
		if got := evalData(t, ins, arch, "mount", [6]uint64{}); got != Errno(1) {
			t.Errorf("%s mount action=0x%x, want EPERM", arch.Name, got)
		}
		if got := evalData(t, ins, arch, "clone3", [6]uint64{}); got != Errno(38) {
			t.Errorf("%s clone3 action=0x%x, want ENOSYS", arch.Name, got)
		}
	}
}

func TestArchTables(t *testing.T) {
	for _, arch := range []Arch{ArchAMD64, ArchARM64} {
		if got := arch.Syscalls["clone3"]; got != 435 {
			t.Errorf("%s clone3=%d, want 435", arch.Name, got)
		}
		if got := arch.Syscalls["io_uring_setup"]; got != 425 {
			t.Errorf("%s io_uring_setup=%d, want 425", arch.Name, got)
		}
		if got := arch.Syscalls["openat2"]; got != 437 {
			t.Errorf("%s openat2=%d, want 437", arch.Name, got)
		}
	}
	if ArchAMD64.Syscalls["mount"] != 165 || ArchARM64.Syscalls["mount"] != 40 {
		t.Errorf("unexpected mount syscall numbers: amd64=%d arm64=%d", ArchAMD64.Syscalls["mount"], ArchARM64.Syscalls["mount"])
	}
	if ArchAMD64.Syscalls["socket"] != 41 || ArchARM64.Syscalls["socket"] != 198 {
		t.Errorf("unexpected socket syscall numbers")
	}
	if _, err := ArchByName("riscv64"); err == nil {
		t.Error("unsupported arch should fail")
	}
}

func TestClone3CannotBypassNamespaceFilter(t *testing.T) {
	for _, arch := range []Arch{ArchAMD64, ArchARM64} {
		t.Run(arch.Name, func(t *testing.T) {
			// Deny-mode profile that forgets to mention clone3 must still get
			// ENOSYS on clone3 when namespace filtering is enabled.
			prof := Profile{Mode: ModeDeny, DefaultAction: "allow", Rules: map[string]string{"mount": "errno:EPERM"}}
			ins, err := Compile(prof, arch)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			if got := evalData(t, ins, arch, "clone3", [6]uint64{}); got != Errno(38) {
				t.Errorf("deny-mode clone3 action=0x%x, want ENOSYS", got)
			}
			// An explicit allow for clone3 is overridden for the same reason.
			prof.Rules["clone3"] = "allow"
			ins, err = Compile(prof, arch)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			if got := evalData(t, ins, arch, "clone3", [6]uint64{}); got != Errno(38) {
				t.Errorf("explicit allow clone3 action=0x%x, want ENOSYS", got)
			}
			// Allow-mode profile that lists clone3 still gets ENOSYS.
			allow := AllowProfile([]string{"read", "write", "close", "execve", "exit_group", "clone", "clone3", "ioctl", "socket", "futex", "mmap", "rt_sigaction"})
			ins, err = Compile(allow, arch)
			if err != nil {
				t.Fatalf("Compile allow: %v", err)
			}
			if got := evalData(t, ins, arch, "clone3", [6]uint64{}); got != Errno(38) {
				t.Errorf("allow-mode clone3 action=0x%x, want ENOSYS", got)
			}
			// With the clone filter disabled, an explicit rule is honored.
			disabled := false
			allow.ArgFilters.CloneNamespaces = &disabled
			ins, err = Compile(allow, arch)
			if err != nil {
				t.Fatalf("Compile allow disabled: %v", err)
			}
			if got := evalData(t, ins, arch, "clone3", [6]uint64{}); got != RetAllow {
				t.Errorf("clone3 with filter disabled action=0x%x, want ALLOW", got)
			}
		})
	}
}

func TestUnknownSyscallNamesAreRejected(t *testing.T) {
	prof := DefaultDenyProfile()
	prof.Rules["definitely_not_a_syscall"] = "errno:EPERM"
	if err := prof.Validate(); err == nil {
		t.Error("Validate accepted an unknown syscall name")
	}
	if _, err := Compile(prof, ArchAMD64); err == nil {
		t.Error("Compile accepted an unknown syscall name (would fail open)")
	}
}
