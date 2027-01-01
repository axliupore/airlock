package seccomp

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Profile modes.
const (
	ModeDeny  = "deny"
	ModeAllow = "allow"
)

// Profile is a portable (JSON/YAML serialisable) seccomp policy.
type Profile struct {
	Version       int               `yaml:"version" json:"version"`
	Mode          string            `yaml:"mode" json:"mode"`
	DefaultAction string            `yaml:"default_action,omitempty" json:"default_action,omitempty"`
	Rules         map[string]string `yaml:"rules,omitempty" json:"rules,omitempty"`
	ArgFilters    *ArgFilters       `yaml:"arg_filters,omitempty" json:"arg_filters,omitempty"`
}

// ArgFilters toggles the built-in argument filters.
type ArgFilters struct {
	CloneNamespaces *bool    `yaml:"clone_namespaces,omitempty" json:"clone_namespaces,omitempty"`
	IoctlTIOCSTI    *bool    `yaml:"ioctl_tiocsti,omitempty" json:"ioctl_tiocsti,omitempty"`
	SocketDomains   []string `yaml:"socket_domains,omitempty" json:"socket_domains,omitempty"`
	SocketTypes     []string `yaml:"socket_types,omitempty" json:"socket_types,omitempty"`
}

// ParseAction converts a profile action string into a seccomp return value.
func ParseAction(s string) (uint32, error) {
	a := strings.ToLower(strings.TrimSpace(s))
	switch a {
	case "allow":
		return RetAllow, nil
	case "kill", "kill_process":
		return RetKillProcess, nil
	case "kill_thread":
		return RetKillThread, nil
	case "trap":
		return RetTrap, nil
	}
	a = strings.TrimPrefix(a, "errno:")
	if n, err := strconv.ParseUint(a, 10, 16); err == nil {
		return Errno(uint32(n)), nil
	}
	if n, ok := errnoByName[strings.ToUpper(a)]; ok {
		return Errno(n), nil
	}
	return 0, fmt.Errorf("seccomp: unknown action %q", s)
}

var errnoByName = map[string]uint32{
	"EPERM":      1,
	"ENOENT":     2,
	"EIO":        5,
	"E2BIG":      7,
	"EACCES":     13,
	"EFAULT":     14,
	"EBUSY":      16,
	"EEXIST":     17,
	"ENODEV":     19,
	"ENOTDIR":    20,
	"EISDIR":     21,
	"EINVAL":     22,
	"ENFILE":     23,
	"EMFILE":     24,
	"ENOSPC":     28,
	"EROFS":      30,
	"EPIPE":      32,
	"ERANGE":     34,
	"ENOSYS":     38,
	"ENOTEMPTY":  39,
	"ELOOP":      40,
	"EOPNOTSUPP": 95,
	"ENOTSUP":    95,
}

// DefaultDenyProfile returns the default deny-mode profile used by templates.
func DefaultDenyProfile() Profile {
	rules := make(map[string]string, len(defaultDenySyscalls)+1)
	for _, name := range defaultDenySyscalls {
		rules[name] = "errno:EPERM"
	}
	rules["clone3"] = "errno:ENOSYS"
	return Profile{
		Version:       1,
		Mode:          ModeDeny,
		DefaultAction: "allow",
		Rules:         rules,
		ArgFilters:    defaultArgFilters(),
	}
}

// AllowProfile builds a strict allow-list profile. The pre-exec Go runtime
// syscalls required by the shim are intentionally NOT injected automatically:
// templates must list everything they need and pass compatibility tests.
func AllowProfile(syscalls []string) Profile {
	rules := make(map[string]string, len(syscalls))
	for _, s := range syscalls {
		rules[s] = "allow"
	}
	return Profile{
		Version:       1,
		Mode:          ModeAllow,
		DefaultAction: "kill_process",
		Rules:         rules,
		ArgFilters:    defaultArgFilters(),
	}
}

var defaultDenySyscalls = []string{
	// Namespace / mount / privilege transitions.
	"mount", "umount2", "pivot_root", "chroot", "setns", "unshare",
	"mount_setattr", "open_tree", "move_mount", "fsopen", "fsmount", "fspick",
	// Modules, reboot, time, host identity.
	"kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module",
	"reboot", "swapon", "swapoff", "acct", "settimeofday", "clock_settime",
	"clock_adjtime", "adjtimex", "sethostname", "setdomainname",
	// Identity changes are done by the shim before seccomp is installed.
	"setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid",
	"setgroups", "setfsuid", "setfsgid", "capset",
	// Kernel attack surface.
	"bpf", "perf_event_open", "userfaultfd",
	"io_uring_setup", "io_uring_enter", "io_uring_register",
	"keyctl", "add_key", "request_key",
	"process_vm_readv", "process_vm_writev", "kcmp", "pidfd_getfd",
	"ptrace", "open_by_handle_at", "name_to_handle_at",
	// Misc kernel information leaks.
	"syslog", "lookup_dcookie", "fanotify_init",
}

func defaultArgFilters() *ArgFilters {
	t := true
	return &ArgFilters{
		CloneNamespaces: &t,
		IoctlTIOCSTI:    &t,
		SocketDomains:   []string{"unix", "inet", "inet6"},
		SocketTypes:     []string{"stream", "dgram"},
	}
}

// LoadProfileFile reads a YAML or JSON profile from disk.
func LoadProfileFile(path string) (Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, err
	}
	return LoadProfile(data)
}

// LoadProfile parses a YAML or JSON profile.
func LoadProfile(data []byte) (Profile, error) {
	var p Profile
	if err := yaml.Unmarshal(data, &p); err != nil {
		return Profile{}, fmt.Errorf("seccomp profile: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// Validate checks profile structure, filling defaults where appropriate.
func (p *Profile) Validate() error {
	if p.Version == 0 {
		p.Version = 1
	}
	if p.Version != 1 {
		return fmt.Errorf("seccomp profile: unsupported version %d", p.Version)
	}
	if p.Mode == "" {
		p.Mode = ModeDeny
	}
	if p.Mode != ModeDeny && p.Mode != ModeAllow {
		return fmt.Errorf("seccomp profile: invalid mode %q", p.Mode)
	}
	if p.DefaultAction == "" {
		if p.Mode == ModeAllow {
			p.DefaultAction = "kill_process"
		} else {
			p.DefaultAction = "allow"
		}
	}
	if _, err := ParseAction(p.DefaultAction); err != nil {
		return err
	}
	for name, act := range p.Rules {
		if name == "" {
			return errors.New("seccomp profile: empty syscall name")
		}
		if !knownSyscall(normalizeSyscallName(name)) {
			return fmt.Errorf("seccomp profile: unknown syscall %q (typos must not fail open)", name)
		}
		if _, err := ParseAction(act); err != nil {
			return fmt.Errorf("syscall %s: %w", name, err)
		}
	}
	if p.ArgFilters == nil {
		p.ArgFilters = defaultArgFilters()
	}
	return nil
}

// knownSyscall reports whether name exists in at least one supported arch
// table. Arch-specific syscalls are allowed; misspelled names are rejected so
// a deny rule cannot silently disappear.
func knownSyscall(name string) bool {
	if _, ok := ArchAMD64.Syscalls[name]; ok {
		return true
	}
	_, ok := ArchARM64.Syscalls[name]
	return ok
}

// Normalized returns a copy with defaults filled and deterministic rule order.
func (p Profile) Normalized() (Profile, []string, error) {
	cp := p
	cp.Rules = make(map[string]string, len(p.Rules))
	for k, v := range p.Rules {
		cp.Rules[k] = v
	}
	if cp.ArgFilters == nil {
		cp.ArgFilters = defaultArgFilters()
	} else {
		af := *cp.ArgFilters
		af.SocketDomains = append([]string(nil), cp.ArgFilters.SocketDomains...)
		af.SocketTypes = append([]string(nil), cp.ArgFilters.SocketTypes...)
		def := defaultArgFilters()
		if af.CloneNamespaces == nil {
			af.CloneNamespaces = def.CloneNamespaces
		}
		if af.IoctlTIOCSTI == nil {
			af.IoctlTIOCSTI = def.IoctlTIOCSTI
		}
		if len(af.SocketDomains) == 0 {
			af.SocketDomains = def.SocketDomains
		}
		if len(af.SocketTypes) == 0 {
			af.SocketTypes = def.SocketTypes
		}
		cp.ArgFilters = &af
	}
	if err := cp.Validate(); err != nil {
		return Profile{}, nil, err
	}
	names := make([]string, 0, len(cp.Rules))
	for name := range cp.Rules {
		names = append(names, name)
	}
	sort.Strings(names)
	return cp, names, nil
}

func socketDomainValue(name string) (uint32, bool) {
	switch strings.ToLower(name) {
	case "unix", "local":
		return 1, true
	case "inet", "ipv4":
		return 2, true
	case "inet6", "ipv6":
		return 10, true
	default:
		if n, err := strconv.ParseUint(name, 10, 32); err == nil {
			return uint32(n), true
		}
		return 0, false
	}
}

func socketTypeValue(name string) (uint32, bool) {
	switch strings.ToLower(name) {
	case "stream":
		return 1, true
	case "dgram":
		return 2, true
	case "seqpacket":
		return 5, true
	default:
		if n, err := strconv.ParseUint(name, 10, 32); err == nil {
			return uint32(n), true
		}
		return 0, false
	}
}
