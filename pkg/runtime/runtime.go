// Package runtime defines the stable runtime interfaces and value types
// shared by the control plane, worker and runtime implementations.
//
// The types in this package are deliberately free of Linux-specific imports
// so that clients (CLI, MCP server, tests) can import them on any platform.
package runtime

import (
	"context"
	"io"
	"io/fs"
	"os"
	"time"
)

// Tier identifies the isolation tier used to run a sandbox.
type Tier string

const (
	TierNative      Tier = "native"
	TierGVisor      Tier = "gvisor"
	TierFirecracker Tier = "firecracker"
)

// Resources is the session-level resource budget for a sandbox.
type Resources struct {
	CPUMilli    int64 `json:"cpu_milli"`    // 1000 = 1 vCPU
	MemoryBytes int64 `json:"memory_bytes"` // cgroup memory.max
	PidsLimit   int64 `json:"pids_limit"`   // cgroup pids.max
	DiskBytes   int64 `json:"disk_bytes"`   // hard limit for the writable upper layer
}

// NetworkMode selects how a sandbox can reach the network.
type NetworkMode string

const (
	NetworkNone  NetworkMode = "none"
	NetworkProxy NetworkMode = "proxy"
)

// NetworkSpec describes the sandbox network policy.
type NetworkSpec struct {
	Mode        NetworkMode `json:"mode"`
	AllowHosts  []string    `json:"allow_hosts,omitempty"`
	EgressBytes int64       `json:"egress_bytes,omitempty"`
}

// Spec describes a sandbox to create.
type Spec struct {
	ID        string            `json:"id"`
	Tenant    string            `json:"tenant"`
	Template  string            `json:"template"`
	Tier      Tier              `json:"tier"`
	Resources Resources         `json:"resources"`
	Network   NetworkSpec       `json:"network"`
	Env       map[string]string `json:"env,omitempty"`
	Workdir   string            `json:"workdir,omitempty"`
	TTL       time.Duration     `json:"ttl,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

// ExecSpec describes a single command execution inside a sandbox.
type ExecSpec struct {
	Argv    []string          `json:"argv"`
	Cwd     string            `json:"cwd,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	TTY     bool              `json:"tty,omitempty"`
	Rows    uint16            `json:"rows,omitempty"`
	Cols    uint16            `json:"cols,omitempty"`
	Timeout time.Duration     `json:"timeout,omitempty"`
}

// ExitReason classifies how an exec terminated.
type ExitReason string

const (
	ExitExited     ExitReason = "exited"
	ExitSignaled   ExitReason = "signaled"
	ExitTimeout    ExitReason = "timeout"
	ExitOOM        ExitReason = "oom"
	ExitKilled     ExitReason = "killed"
	ExitStartError ExitReason = "start_error"
	ExitDenied     ExitReason = "denied"
)

// Exit is the terminal result of an exec.
type Exit struct {
	Reason          ExitReason `json:"reason"`
	Code            int        `json:"exit_code"`
	Signal          int        `json:"signal"`
	CPUUsec         int64      `json:"cpu_usec"`
	PeakMemoryBytes int64      `json:"peak_memory_bytes"`
	OOMKilled       bool       `json:"oom_killed"`
	Truncated       bool       `json:"truncated"`
	Error           string     `json:"error,omitempty"`
}

// Stats is a point-in-time snapshot of sandbox resource usage.
type Stats struct {
	CPUUsec       int64 `json:"cpu_usec"`
	MemoryCurrent int64 `json:"memory_current"`
	MemoryPeak    int64 `json:"memory_peak"`
	PidsCurrent   int64 `json:"pids_current"`
	PidsPeak      int64 `json:"pids_peak"`
	OOMKills      int64 `json:"oom_kills"`
}

// FileInfo describes one directory entry inside a sandbox.
type FileInfo struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Mode  string `json:"mode"`
	IsDir bool   `json:"is_dir"`
}

// Exec is a running or finished command.
type Exec interface {
	ID() string
	Stdin() io.WriteCloser
	Stdout() io.Reader
	Stderr() io.Reader
	Resize(rows, cols uint16) error
	Signal(sig os.Signal) error
	Wait(ctx context.Context) (Exit, error)
}

// Sandbox is a live isolated environment.
type Sandbox interface {
	ID() string
	Exec(ctx context.Context, spec ExecSpec) (Exec, error)
	WriteFile(ctx context.Context, path string, r io.Reader, mode fs.FileMode) error
	ReadFile(ctx context.Context, path string, w io.Writer) (int64, error)
	List(ctx context.Context, path string) ([]FileInfo, error)
	Snapshot(ctx context.Context, name string) (string, error) // snapshot id
	Stats(ctx context.Context) (Stats, error)
	Destroy(ctx context.Context) error
}

// SandboxInfo is a lightweight listing record.
type SandboxInfo struct {
	ID       string `json:"id"`
	Tenant   string `json:"tenant"`
	Template string `json:"template"`
	Tier     Tier   `json:"tier"`
	State    string `json:"state"`
}

// Runtime creates sandboxes and cleans up leaked ones.
type Runtime interface {
	Create(ctx context.Context, spec Spec) (Sandbox, error)
	Restore(ctx context.Context, spec Spec, snapshotID string) (Sandbox, error)
	List(ctx context.Context) ([]SandboxInfo, error)
	GC(ctx context.Context, alive func(id string) bool) error
}
