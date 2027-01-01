package worker

import (
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/axliupore/airlock/pkg/runtime"
)

// Disk modes accepted by Config.DiskMode.
const (
	DiskModeLoop  = "loop"
	DiskModeTmpfs = "tmpfs"
)

// Overlay modes accepted by Config.OverlayMode.
const (
	OverlayModeInit   = "init"   // __init mounts overlay inside the userns (userxattr)
	OverlayModeWorker = "worker" // worker pre-mounts overlay in the host namespace (fallback)
)

// Config configures the native worker Manager.
type Config struct {
	StateDir         string
	CgroupRoot       string
	WorkerName       string
	InitBinary       string // absolute path to airlock-sandbox (with __init/__exec)
	TemplatesDir     string
	UIDBase          uint32
	UIDSlots         int
	SnapshotUID      uint32 // shared host uid/gid mapped into every sandbox for snapshot layers
	DiskMode         string // loop | tmpfs
	OverlayMode      string // init | worker
	DefaultResources runtime.Resources
	InitTimeout      time.Duration
	OutputLimitBytes int64
	MaxFileBytes     int64
	FileNoSymlinks   bool
	// MaxRecordingBytes caps one exec recording (asciinema v2 cast) written
	// under StateDir/recordings. 0 = default 32 MiB; negative disables
	// recording entirely.
	MaxRecordingBytes int64
	// DisableLandlock is an explicit, loud opt-out for development kernels
	// without Landlock ABI >= 3. The default (false) keeps Landlock enabled
	// and fail-closed: sandbox creation fails when the kernel cannot enforce
	// every right the policy relies on.
	DisableLandlock bool
	// AllowDegradedMounts is an explicit opt-out that accepts failed
	// read-only/mask remounts. Default false = sandbox creation fails closed.
	AllowDegradedMounts bool
	NetworkCIDR         string         // IPv4 CIDR for proxy-mode veth IPAM (default 10.200.0.0/16)
	ProxyPort           int            // host egress proxy port allowed by nftables (default 3128)
	WarmPool            map[string]int // template -> target ready warm containers
	ExtraTemplates      map[string]*Template
}

// WithDefaults fills zero fields with defaults suitable for a root worker.
func (c Config) WithDefaults() Config {
	if c.StateDir == "" {
		c.StateDir = "/run/airlock"
	}
	if c.CgroupRoot == "" {
		c.CgroupRoot = "/sys/fs/cgroup/airlock.slice"
	}
	if c.WorkerName == "" {
		c.WorkerName = "worker-dev"
	}
	if c.TemplatesDir == "" {
		c.TemplatesDir = "/var/lib/airlock/templates"
	}
	if c.UIDBase == 0 {
		c.UIDBase = 100000
	}
	if c.UIDSlots == 0 {
		c.UIDSlots = 256
	}
	if c.SnapshotUID == 0 {
		if c.UIDBase > 1 {
			c.SnapshotUID = c.UIDBase - 1
		} else {
			c.SnapshotUID = 99999
		}
	}
	if c.DiskMode == "" {
		c.DiskMode = DiskModeLoop
	}
	if c.OverlayMode == "" {
		c.OverlayMode = OverlayModeInit
	}
	def := c.DefaultResources
	if def.CPUMilli == 0 {
		def.CPUMilli = 1000
	}
	if def.MemoryBytes == 0 {
		def.MemoryBytes = 512 << 20
	}
	if def.PidsLimit == 0 {
		def.PidsLimit = 256
	}
	if def.DiskBytes == 0 {
		def.DiskBytes = 512 << 20
	}
	c.DefaultResources = def
	if c.InitTimeout == 0 {
		c.InitTimeout = 15 * time.Second
	}
	if c.OutputLimitBytes == 0 {
		c.OutputLimitBytes = 1 << 20
	}
	if c.MaxFileBytes == 0 {
		c.MaxFileBytes = 16 << 20
	}
	if c.NetworkCIDR == "" {
		// Derive a deterministic per-worker /16 so multiple workers on one
		// host do not collide in the same IPAM range.
		h := sha256.Sum256([]byte(c.WorkerName))
		octet := 16 + int(h[0])%200 // 16..215
		c.NetworkCIDR = fmt.Sprintf("10.%d.0.0/16", octet)
	}
	if c.ProxyPort == 0 {
		c.ProxyPort = 3128
	}
	return c
}
