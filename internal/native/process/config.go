// Package process implements the sandbox __init supervisor and the one-shot
// __exec shim. Linux-only implementation files are guarded by build tags;
// the configuration types live here so other packages can import them on any
// platform.
package process

import (
	"github.com/axliupore/airlock/internal/native/landlock"
	"github.com/axliupore/airlock/internal/native/seccomp"
)

// InitConfig is written to the config fd (fd 4) passed to __init.
type InitConfig struct {
	Lower               []string          `json:"lower"`
	Upper               string            `json:"upper"`
	Work                string            `json:"work"`
	Merged              string            `json:"merged"`
	ShimPath            string            `json:"shim_path"`
	OverlayPreMounted   bool              `json:"overlay_pre_mounted,omitempty"`
	Hostname            string            `json:"hostname"`
	Workdir             string            `json:"workdir"`
	Env                 map[string]string `json:"env,omitempty"`
	DefaultUID          uint32            `json:"default_uid,omitempty"`
	DefaultGID          uint32            `json:"default_gid,omitempty"`
	Seccomp             *seccomp.Profile  `json:"seccomp,omitempty"`
	Landlock            *landlock.Policy  `json:"landlock,omitempty"`
	DevShmSizeBytes     int64             `json:"dev_shm_size_bytes,omitempty"`
	MaskPaths           []string          `json:"mask_paths,omitempty"`
	FileNoSymlinks      bool              `json:"file_no_symlinks,omitempty"`
	AllowDegradedMounts bool              `json:"allow_degraded_mounts,omitempty"`
}

// Identity is the uid/gid the exec target should run as inside the userns.
type Identity struct {
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
}

// RlimitSpec mirrors the rlimits sent in exec_req.
type RlimitSpec struct {
	Nofile uint64 `json:"nofile"`
	Core   uint64 `json:"core"`
}

// ShimSpec is written to the spec fd (fd 3) passed to __exec.
type ShimSpec struct {
	Argv     []string          `json:"argv"`
	Cwd      string            `json:"cwd"`
	Env      map[string]string `json:"env"`
	Identity *Identity         `json:"identity,omitempty"`
	Rlimits  RlimitSpec        `json:"rlimits"`
	Seccomp  seccomp.Profile   `json:"seccomp"`
	Landlock landlock.Policy   `json:"landlock"`
}

// DefaultMaskPaths are /proc entries hidden from sandbox processes.
var DefaultMaskPaths = []string{
	"/proc/kcore",
	"/proc/keys",
	"/proc/timer_list",
	"/proc/sched_debug",
	"/proc/sysrq-trigger",
	"/proc/acpi",
	"/proc/scsi",
	"/proc/kallsyms",
	"/proc/modules",
	"/proc/irq",
	"/proc/bus",
}
