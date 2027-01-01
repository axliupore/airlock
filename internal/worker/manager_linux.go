//go:build linux

package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/axliupore/airlock/internal/native/cgroup"
	"github.com/axliupore/airlock/internal/native/diskquota"
	"github.com/axliupore/airlock/internal/native/initproto"
	"github.com/axliupore/airlock/internal/native/landlock"
	"github.com/axliupore/airlock/internal/native/netns"
	"github.com/axliupore/airlock/internal/native/process"
	"github.com/axliupore/airlock/internal/native/rootfs"
	"github.com/axliupore/airlock/pkg/runtime"
	"golang.org/x/sys/unix"
)

var _ runtime.Runtime = (*Manager)(nil)

// SandboxIDByIP maps a proxy-mode sandbox veth peer IP back to its sandbox id.
// It is used by the embedded egress proxy resolver.
func (m *Manager) SandboxIDByIP(ip net.IP) (string, bool) {
	if m == nil || m.net == nil {
		return "", false
	}
	return m.net.LookupByIP(ip)
}

// NetworkCIDR returns the veth CIDR used for proxy-mode sandboxes.
func (m *Manager) NetworkCIDR() string {
	if m == nil || m.net == nil {
		return ""
	}
	return m.net.Config().CIDR
}

// Manager creates cold sandboxes using the native engine. It implements
// runtime.Runtime.
type Manager struct {
	cfg     Config
	cg      *cgroup.Manager
	uids    *UIDAllocator
	store   *TemplateStore
	initBin string // worker-owned executable copy accessible to sandbox uids
	net     *netns.Manager

	mu        sync.Mutex
	sandboxes map[string]*nativeSandbox
	creating  map[string]bool
	// claiming protects warm containers between pool.take() and their
	// insertion into sandboxes from Manager.GC.
	claiming map[*nativeSandbox]bool

	layerMu sync.Mutex

	pools   map[string]*warmPool
	warmSeq atomic.Int64
}

// NewManager validates configuration and prepares the worker directories and
// cgroup slice. It requires root (or CAP_SYS_ADMIN + writable cgroup v2).
func NewManager(cfg Config) (*Manager, error) {
	cfg = cfg.WithDefaults()
	if cfg.InitBinary == "" {
		return nil, errors.New("worker: InitBinary is required")
	}
	bin, err := filepath.Abs(cfg.InitBinary)
	if err != nil {
		return nil, fmt.Errorf("worker: resolve InitBinary: %w", err)
	}
	fi, err := os.Stat(bin)
	if err != nil {
		return nil, fmt.Errorf("worker: InitBinary: %w", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("worker: InitBinary %s is a directory", bin)
	}
	cfg.InitBinary = bin
	if cfg.StateDir, err = filepath.Abs(cfg.StateDir); err != nil {
		return nil, err
	}
	// StateDir must be traversable by sandbox host uids (its subdirectories
	// are chowned per sandbox) but must not be listable by local users.
	if err := os.MkdirAll(cfg.StateDir, 0o711); err != nil {
		return nil, fmt.Errorf("worker: state dir: %w", err)
	}
	if err := os.Chmod(cfg.StateDir, 0o711); err != nil {
		return nil, fmt.Errorf("worker: state dir chmod: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.StateDir, "sandboxes"), 0o711); err != nil {
		return nil, fmt.Errorf("worker: state dir: %w", err)
	}
	if err := os.Chmod(filepath.Join(cfg.StateDir, "sandboxes"), 0o711); err != nil {
		return nil, fmt.Errorf("worker: state dir chmod: %w", err)
	}
	installBin, err := installInitBinary(cfg.StateDir, bin)
	if err != nil {
		return nil, fmt.Errorf("worker: install init binary: %w", err)
	}
	if cfg.TemplatesDir != "" {
		if cfg.TemplatesDir, err = filepath.Abs(cfg.TemplatesDir); err != nil {
			return nil, err
		}
	}
	uids, err := NewUIDAllocator(cfg.UIDBase, cfg.UIDSlots)
	if err != nil {
		return nil, err
	}
	cg, err := cgroup.NewManager(cfg.CgroupRoot, cfg.WorkerName)
	if err != nil {
		return nil, err
	}
	if err := cg.EnsureWorker(); err != nil {
		return nil, fmt.Errorf("worker: prepare cgroup hierarchy: %w", err)
	}
	netMgr, err := netns.NewManager(netns.Config{
		CIDR: cfg.NetworkCIDR, ProxyPort: cfg.ProxyPort, WorkerID: cfg.WorkerName,
	})
	if err != nil {
		return nil, fmt.Errorf("worker: network config: %w", err)
	}
	m := &Manager{
		cfg:       cfg,
		cg:        cg,
		uids:      uids,
		store:     &TemplateStore{Dir: cfg.TemplatesDir},
		initBin:   installBin,
		net:       netMgr,
		sandboxes: make(map[string]*nativeSandbox),
		creating:  make(map[string]bool),
		claiming:  make(map[*nativeSandbox]bool),
		pools:     make(map[string]*warmPool),
	}
	for name, target := range cfg.WarmPool {
		if target <= 0 {
			continue
		}
		tmpl, err := m.resolveTemplate(name)
		if err != nil {
			return nil, fmt.Errorf("worker: warm pool template %q: %w", name, err)
		}
		m.pools[name] = newWarmPool(m, tmpl, target)
	}
	for _, p := range m.pools {
		p.start()
	}
	return m, nil
}

// Close stops warm pool workers and destroys unclaimed warm containers.
func (m *Manager) Close(ctx context.Context) error {
	for _, p := range m.pools {
		p.closeAndWait(ctx)
	}
	return nil
}

// installInitBinary copies the airlock-sandbox binary into the worker state
// directory with traversable permissions. The sandbox's mapped host uid must
// be able to execute __init and the shim, while development binaries (for
// example `go run`'s /tmp/go-buildXXXX/b001/exe) often live in 0700
// directories that the mapped uid cannot traverse.
func installInitBinary(stateDir, src string) (string, error) {
	binDir := filepath.Join(stateDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(binDir, "airlock-sandbox")
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.CreateTemp(binDir, ".airlock-sandbox.*.tmp")
	if err != nil {
		return "", err
	}
	tmp := out.Name()
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(tmp)
	}
	if _, err := io.Copy(out, in); err != nil {
		cleanup()
		return "", err
	}
	if err := out.Chmod(0o755); err != nil {
		cleanup()
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return dst, nil
}

// Config returns the effective configuration.
func (m *Manager) Config() Config { return m.cfg }

func (m *Manager) resolveTemplate(name string) (*Template, error) {
	if name == "" {
		return nil, errors.New("worker: template name is required")
	}
	if t, ok := m.cfg.ExtraTemplates[name]; ok && t != nil {
		return t, nil
	}
	if m.cfg.TemplatesDir == "" {
		return nil, fmt.Errorf("worker: template %q not registered and TemplatesDir is empty", name)
	}
	return m.store.Load(name)
}

// layersUnderStateDir reports whether any lower layer lives in the worker's
// snapshot-layer cache. Such layers are root-only (0700) and must be mounted
// by the worker in the host namespace, because sandbox host uids cannot
// traverse them inside a user namespace.
func layersUnderStateDir(layers []string, stateDir string) bool {
	cacheRoot := filepath.Clean(filepath.Join(stateDir, "layers")) + string(os.PathSeparator)
	for _, l := range layers {
		abs, err := filepath.Abs(l)
		if err != nil {
			continue
		}
		if strings.HasPrefix(abs+string(os.PathSeparator), cacheRoot) {
			return true
		}
	}
	return false
}

func mergeResources(spec, tmpl, def runtime.Resources) runtime.Resources {
	pick := func(vals ...int64) int64 {
		for _, v := range vals {
			if v > 0 {
				return v
			}
		}
		return 0
	}
	return runtime.Resources{
		CPUMilli:    pick(spec.CPUMilli, tmpl.CPUMilli, def.CPUMilli),
		MemoryBytes: pick(spec.MemoryBytes, tmpl.MemoryBytes, def.MemoryBytes),
		PidsLimit:   pick(spec.PidsLimit, tmpl.PidsLimit, def.PidsLimit),
		DiskBytes:   pick(spec.DiskBytes, tmpl.DiskBytes, def.DiskBytes),
	}
}

func validateSandboxID(id string) error {
	if id == "" || len(id) > 64 {
		return fmt.Errorf("invalid sandbox id %q", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return fmt.Errorf("invalid sandbox id %q: forbidden character %q", id, c)
	}
	return nil
}

func sandboxHostname(id string) string {
	h := "sb-" + id
	if len(h) > 63 {
		h = h[:63]
	}
	return h
}

// Create implements runtime.Runtime: claim a warm container when possible,
// otherwise cold-create a sandbox from the template.
func (m *Manager) Create(ctx context.Context, spec runtime.Spec) (runtime.Sandbox, error) {
	if err := validateSandboxID(spec.ID); err != nil {
		return nil, fmt.Errorf("worker: %w", err)
	}
	tmpl, err := m.resolveTemplate(spec.Template)
	if err != nil {
		return nil, err
	}
	res := mergeResources(spec.Resources, tmpl.Resources, m.cfg.DefaultResources)
	if res.DiskBytes < 16<<20 {
		return nil, fmt.Errorf("worker: disk_bytes %d is too small (need >= 16MiB)", res.DiskBytes)
	}
	m.mu.Lock()
	_, exists := m.sandboxes[spec.ID]
	m.mu.Unlock()
	if exists {
		return nil, fmt.Errorf("worker: sandbox %s already exists", spec.ID)
	}

	// Try warm pool first.
	if pool := m.pools[spec.Template]; pool != nil {
		warmRes := mergeResources(runtime.Resources{}, tmpl.Resources, m.cfg.DefaultResources)
		// The warm container's disk image is fixed at warmRes.DiskBytes and
		// cannot be resized on claim, so only an exact match is allowed.
		// Smaller requests must cold-create to honor the requested disk quota.
		if res.DiskBytes == warmRes.DiskBytes {
			if warmSb := pool.take(); warmSb != nil {
				m.mu.Lock()
				m.claiming[warmSb] = true
				m.mu.Unlock()
				if err := warmSb.claim(ctx, spec, res); err == nil {
					m.mu.Lock()
					delete(m.claiming, warmSb)
					if _, dup := m.sandboxes[spec.ID]; dup {
						m.mu.Unlock()
						// The map entry belongs to another sandbox; only
						// tear down this warm instance, never delete the
						// other sandbox's entry.
						warmSb.forceCleanup()
						return nil, fmt.Errorf("worker: sandbox %s already exists", spec.ID)
					}
					m.sandboxes[spec.ID] = warmSb
					m.mu.Unlock()
					pool.recordHit()
					return warmSb, nil
				} else {
					m.mu.Lock()
					delete(m.claiming, warmSb)
					m.mu.Unlock()
					log.Printf("worker: warm claim for %s failed, falling back to cold: %v", spec.ID, err)
					warmSb.forceCleanup()
				}
			}
		}
		pool.recordMiss()
	}

	return m.createCold(ctx, spec, tmpl, res)
}

// createCold creates a sandbox from scratch using tmpl and res.
func (m *Manager) createCold(ctx context.Context, spec runtime.Spec, tmpl *Template, res runtime.Resources) (*nativeSandbox, error) {
	sb := &nativeSandbox{
		mgr:          m,
		id:           spec.ID,
		spec:         spec,
		tmpl:         tmpl,
		resources:    res,
		uidSlot:      -1,
		active:       make(map[string]*nativeExec),
		pending:      make(map[string]*pendingExec),
		pendingFiles: make(map[string]chan fileResp),
		initDone:     make(chan struct{}),
	}
	m.mu.Lock()
	if _, exists := m.sandboxes[spec.ID]; exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("worker: sandbox %s already exists", spec.ID)
	}
	m.sandboxes[spec.ID] = sb
	m.creating[spec.ID] = true
	m.mu.Unlock()

	ok := false
	defer func() {
		m.mu.Lock()
		delete(m.creating, spec.ID)
		if !ok {
			delete(m.sandboxes, spec.ID)
		}
		m.mu.Unlock()
		if !ok {
			sb.forceCleanup()
		}
	}()

	if err := sb.prepare(ctx); err != nil {
		return nil, err
	}
	ok = true
	return sb, nil
}

// CreateFromSnapshot creates a sandbox whose read-only lower layers are the
// cached snapshot layer (topmost) plus the template layers. The new upper is
// fresh, so forks share the read-only lower and copy-up on write.
func (m *Manager) CreateFromSnapshot(ctx context.Context, spec runtime.Spec, digest string) (runtime.Sandbox, error) {
	if err := validateSandboxID(spec.ID); err != nil {
		return nil, fmt.Errorf("worker: %w", err)
	}
	layerDir, err := m.snapshotLayerDir(digest)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(layerDir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("worker: snapshot layer %s not cached on this worker: %w", digest, err)
	}
	tmpl, err := m.resolveTemplate(spec.Template)
	if err != nil {
		return nil, err
	}
	res := mergeResources(spec.Resources, tmpl.Resources, m.cfg.DefaultResources)
	if res.DiskBytes < 16<<20 {
		return nil, fmt.Errorf("worker: disk_bytes %d is too small (need >= 16MiB)", res.DiskBytes)
	}
	m.mu.Lock()
	_, exists := m.sandboxes[spec.ID]
	m.mu.Unlock()
	if exists {
		return nil, fmt.Errorf("worker: sandbox %s already exists", spec.ID)
	}
	forkTmpl := *tmpl
	forkTmpl.Layers = append([]string{layerDir}, tmpl.Layers...)
	return m.createCold(ctx, spec, &forkTmpl, res)
}

// Restore implements runtime.Runtime using a cached snapshot layer digest.
func (m *Manager) Restore(ctx context.Context, spec runtime.Spec, snapshotID string) (runtime.Sandbox, error) {
	return m.CreateFromSnapshot(ctx, spec, snapshotID)
}

// List implements runtime.Runtime.
func (m *Manager) List(ctx context.Context) ([]runtime.SandboxInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]runtime.SandboxInfo, 0, len(m.sandboxes))
	for _, sb := range m.sandboxes {
		state := "running"
		sb.mu.Lock()
		if sb.dead {
			state = "failed"
		}
		if sb.destroyed {
			state = "stopped"
		}
		sb.mu.Unlock()
		out = append(out, runtime.SandboxInfo{
			ID: sb.id, Tenant: sb.spec.Tenant, Template: sb.spec.Template, Tier: runtime.TierNative, State: state,
		})
	}
	return out, nil
}

// GC cleans residual sandbox directories/cgroups not in the alive set.
func (m *Manager) GC(ctx context.Context, alive func(id string) bool) error {
	m.mu.Lock()
	active := make(map[string]bool, len(m.sandboxes))
	protected := make(map[string]bool)
	for id, sb := range m.sandboxes {
		active[id] = true
		protected[id] = true
		if sb.dir != "" {
			protected[filepath.Base(sb.dir)] = true
		}
	}
	for id := range m.creating {
		active[id] = true
		protected[id] = true
	}
	for sb := range m.claiming {
		sb.mu.Lock()
		protected[sb.id] = true
		if sb.warmID != "" {
			protected[sb.warmID] = true
		}
		if sb.dir != "" {
			protected[filepath.Base(sb.dir)] = true
		}
		stale := append([]*cgroup.Session(nil), sb.staleSessions...)
		sb.mu.Unlock()
		for _, old := range stale {
			if old != nil {
				protected[strings.TrimPrefix(filepath.Base(old.Path), "sb-")] = true
			}
		}
	}
	m.mu.Unlock()
	for _, p := range m.pools {
		p.mu.Lock()
		for _, sb := range p.ready {
			protected[sb.id] = true
			if sb.dir != "" {
				protected[filepath.Base(sb.dir)] = true
			}
		}
		p.mu.Unlock()
	}
	isAlive := func(id string) bool {
		if protected[id] || active[id] {
			return true
		}
		return alive != nil && alive(id)
	}
	var errs []error

	// Stale sandbox directories.
	dir := filepath.Join(m.cfg.StateDir, "sandboxes")
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			id := e.Name()
			if isAlive(id) {
				continue
			}
			sbDir := filepath.Join(dir, id)
			_ = rootfs.UnmountHostOverlay(filepath.Join(sbDir, "merged"))
			_ = unix.Unmount(filepath.Join(sbDir, "disk"), unix.MNT_DETACH)
			if err := os.RemoveAll(sbDir); err != nil {
				errs = append(errs, fmt.Errorf("remove stale sandbox dir %s: %w", id, err))
			}
		}
	}

	// Stale cgroups under the worker.
	if entries, err := os.ReadDir(m.cg.WorkerPath()); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			var id string
			switch {
			case strings.HasPrefix(name, "sb-"):
				id = strings.TrimPrefix(name, "sb-")
			default:
				continue
			}
			if isAlive(id) {
				continue
			}
			sess := &cgroup.Session{Path: filepath.Join(m.cg.WorkerPath(), name)}
			cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if err := sess.Destroy(cctx); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("destroy stale cgroup %s: %w", name, err))
			}
			cancel()
		}
	}
	// Stale snapshot-layer temp directories (interrupted extraction).
	layersDir := filepath.Join(m.cfg.StateDir, "layers")
	if entries, err := os.ReadDir(layersDir); err == nil {
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp-") {
				_ = os.RemoveAll(filepath.Join(layersDir, e.Name()))
			}
		}
	}
	if m.net != nil {
		if err := m.net.GC(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// prepare creates directories, cgroup, overlay and starts __init up to go.
func (sb *nativeSandbox) prepare(ctx context.Context) error {
	m := sb.mgr
	cfg := m.cfg
	sb.dir = filepath.Join(cfg.StateDir, "sandboxes", sb.id)
	if err := os.MkdirAll(sb.dir, 0o700); err != nil {
		return fmt.Errorf("worker: create sandbox dir: %w", err)
	}
	slot, hostUID, hostGID, err := m.uids.Alloc()
	if err != nil {
		return err
	}
	sb.uidSlot, sb.hostUID, sb.hostGID = slot, hostUID, hostGID
	// The sandbox root in the user namespace maps to hostUID; it must be able
	// to traverse its own state directory (for overlay upper/work/merged).
	if err := os.Chown(sb.dir, int(hostUID), int(hostGID)); err != nil {
		return fmt.Errorf("worker: chown sandbox dir: %w", err)
	}

	// Hard-limited writable disk; upper/ and work/ live on the same fs.
	vol, err := diskquota.Prepare(diskquota.Config{
		Mode:     cfg.DiskMode,
		Dir:      filepath.Join(sb.dir, "disk"),
		Image:    filepath.Join(sb.dir, "disk.img"),
		SizeByte: sb.resources.DiskBytes,
		UID:      int(hostUID),
		GID:      int(hostGID),
	})
	if err != nil {
		return fmt.Errorf("worker: prepare disk (%s): %w", cfg.DiskMode, err)
	}
	sb.volume = vol
	sb.upper, sb.work = vol.Upper, vol.Work
	sb.merged = filepath.Join(sb.dir, "merged")

	preMount := cfg.OverlayMode == OverlayModeWorker || layersUnderStateDir(sb.tmpl.Layers, cfg.StateDir)
	if preMount {
		if err := rootfs.PrepareUpper(sb.upper, int(hostUID), int(hostGID),
			int(hostUID)+int(sb.tmpl.DefaultUID), int(hostGID)+int(sb.tmpl.DefaultGID)); err != nil {
			return err
		}
		if err := rootfs.MountHostOverlay(sb.tmpl.Layers, sb.upper, sb.work, sb.merged); err != nil {
			return fmt.Errorf("worker: pre-mount overlay: %w", err)
		}
		sb.preMounted = true
	} else {
		if err := os.MkdirAll(sb.merged, 0o755); err != nil {
			return fmt.Errorf("worker: create merged dir: %w", err)
		}
	}

	sess, err := m.cg.CreateSession(sb.id, cgroup.Resources{
		CPUMilli:    sb.resources.CPUMilli,
		MemoryBytes: sb.resources.MemoryBytes,
		PidsLimit:   sb.resources.PidsLimit,
	})
	if err != nil {
		return err
	}
	sb.session = sess

	// Control socketpair: worker keeps parent, child gets fd 3.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("worker: socketpair: %w", err)
	}
	conn := initproto.NewConn(fds[0])
	childSock := os.NewFile(uintptr(fds[1]), "init-sock")
	sb.conn = conn

	seccompProfile := sb.tmpl.Seccomp
	landlockPolicy := sb.tmpl.Landlock
	if cfg.DisableLandlock {
		landlockPolicy.Enabled = false
	}
	initCfg := process.InitConfig{
		Lower:               sb.tmpl.Layers,
		Upper:               sb.upper,
		Work:                sb.work,
		Merged:              sb.merged,
		ShimPath:            m.initBin,
		OverlayPreMounted:   sb.preMounted,
		Hostname:            sb.prepareHostname(),
		Workdir:             sb.tmpl.Workdir,
		Env:                 copyStringMap(sb.tmpl.Env),
		DefaultUID:          sb.tmpl.DefaultUID,
		DefaultGID:          sb.tmpl.DefaultGID,
		Seccomp:             &seccompProfile,
		Landlock:            &landlockPolicy,
		DevShmSizeBytes:     64 << 20,
		FileNoSymlinks:      cfg.FileNoSymlinks || sb.tmpl.NoSymlinks,
		AllowDegradedMounts: cfg.AllowDegradedMounts,
	}
	cfgJSON, err := json.Marshal(initCfg)
	if err != nil {
		_ = childSock.Close()
		return fmt.Errorf("worker: marshal init config: %w", err)
	}
	memfd, err := unix.MemfdCreate("airlock-init-config", unix.MFD_CLOEXEC)
	if err != nil {
		_ = childSock.Close()
		return fmt.Errorf("worker: memfd init config: %w", err)
	}
	cfgFile := os.NewFile(uintptr(memfd), "init-config")
	if _, err := cfgFile.Write(cfgJSON); err != nil {
		_ = cfgFile.Close()
		_ = childSock.Close()
		return fmt.Errorf("worker: write init config: %w", err)
	}
	if _, err := cfgFile.Seek(0, 0); err != nil {
		_ = cfgFile.Close()
		_ = childSock.Close()
		return fmt.Errorf("worker: seek init config: %w", err)
	}

	cmd := exec.Command(m.initBin, "__init")
	cmd.Dir = "/"
	cmd.Env = []string{"AIRLOCK_INIT=1"}
	cmd.ExtraFiles = []*os.File{childSock, cfgFile}
	stderrBuf := &limitedBuffer{max: 64 << 10}
	cmd.Stderr = stderrBuf
	// Always create a fresh cgroup namespace. Warm containers keep the
	// sb-warm-* cgroup namespace root pinned until they exit; the old cgroup
	// is tracked as a stale session and removed when the claimed sandbox is
	// destroyed.
	cloneFlags := uintptr(unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNS |
		unix.CLONE_NEWNET | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWCGROUP)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: cloneFlags,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: int(sb.hostUID), Size: 65536},
			// Container uid/gid 65536 is a shared mapped id used for
			// read-only snapshot lower layers (see snapshot.ExtractStream).
			{ContainerID: 65536, HostID: int(cfg.SnapshotUID), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: int(sb.hostGID), Size: 65536},
			{ContainerID: 65536, HostID: int(cfg.SnapshotUID), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
		// Enter the new userns as container uid/gid 0 (mapped to the
		// sandbox's exclusive host range); do not touch setgroups.
		Credential: &syscall.Credential{Uid: 0, Gid: 0, NoSetGroups: true},
		// Deliberately no Pdeathsig (see DESIGN 4.2).
	}
	sb.cmd = cmd
	sb.stderr = stderrBuf
	createStart := time.Now()
	if err := cmd.Start(); err != nil {
		_ = cfgFile.Close()
		_ = childSock.Close()
		return fmt.Errorf("worker: start __init: %w (stderr: %s)", err, stderrBuf.String())
	}
	_ = cfgFile.Close()
	_ = childSock.Close()

	// Wait for init_ready (bounded by InitTimeout and ctx).
	ready, err := sb.waitInitReady(ctx)
	if err != nil {
		return fmt.Errorf("worker: init handshake: %w (init stderr: %s)", err, stderrBuf.String())
	}
	if !ready.MountOK {
		return fmt.Errorf("worker: init reported mount failure (stderr: %s)", stderrBuf.String())
	}
	if landlockPolicy.Enabled && ready.LandlockABI < landlock.RequiredABI {
		return fmt.Errorf("worker: Landlock ABI %d is below required ABI %d (Landlock is fail-closed; set DisableLandlock explicitly only for development)", ready.LandlockABI, landlock.RequiredABI)
	}
	if ready.ProtocolVersion != int(initproto.Version) {
		_ = sb.conn.Send(initproto.MsgError, initproto.ErrorPayload{
			Code: "protocol_mismatch", Message: fmt.Sprintf("unsupported init protocol version %d", ready.ProtocolVersion),
		})
		log.Printf("airlock protocol_mismatch sandbox=%s peer_version=%d", sb.id, ready.ProtocolVersion)
		return fmt.Errorf("protocol_mismatch: init version %d", ready.ProtocolVersion)
	}
	for _, w := range ready.Warnings {
		log.Printf("worker: sandbox=%s init warning: %s", sb.id, w)
	}

	// Place __init in sb-<id>/init before releasing it with go (no race).
	if err := sb.session.AddInit(cmd.Process.Pid); err != nil {
		return fmt.Errorf("worker: add init to cgroup: %w", err)
	}

	sb.waitStarted = true
	go func() {
		err := sb.cmd.Wait()
		sb.mu.Lock()
		sb.initExitErr = err
		sb.initExited = true
		sb.mu.Unlock()
		close(sb.initDone)
	}()
	go sb.dispatchLoop()

	if sb.warm {
		sb.coldStart = time.Since(createStart)
		log.Printf("worker: warm container=%s prewarmed in %s", sb.id, sb.coldStart.Round(time.Millisecond))
		return nil
	}

	if !sb.warm {
		if err := sb.attachNetwork(ctx); err != nil {
			return fmt.Errorf("worker: attach network: %w", err)
		}
	}

	goMsg := initproto.Go{
		SandboxID: sb.id,
		Hostname:  sandboxHostname(sb.id),
		Env:       copyStringMap(sb.spec.Env),
		Workdir:   sb.spec.Workdir,
	}
	if err := sb.conn.Send(initproto.MsgGo, goMsg); err != nil {
		return fmt.Errorf("worker: send go: %w", err)
	}

	sb.coldStart = time.Since(createStart)
	log.Printf("worker: sandbox=%s ready cold_start=%s", sb.id, sb.coldStart.Round(time.Millisecond))
	return nil
}

func (sb *nativeSandbox) prepareHostname() string {
	if sb.warm {
		return "sandbox"
	}
	return sandboxHostname(sb.id)
}

func (sb *nativeSandbox) waitInitReady(ctx context.Context) (initproto.InitReady, error) {
	type res struct {
		t    initproto.MsgType
		body []byte
		fds  []int
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		t, body, fds, err := sb.conn.Recv()
		ch <- res{t, body, fds, err}
	}()
	timer := time.NewTimer(sb.mgr.cfg.InitTimeout)
	defer timer.Stop()
	var r res
	select {
	case r = <-ch:
	case <-timer.C:
		_ = sb.conn.Close()
		return initproto.InitReady{}, fmt.Errorf("timed out after %s waiting for init_ready", sb.mgr.cfg.InitTimeout)
	case <-ctx.Done():
		_ = sb.conn.Close()
		return initproto.InitReady{}, ctx.Err()
	}
	initproto.CloseFDs(r.fds)
	if r.err != nil {
		return initproto.InitReady{}, r.err
	}
	switch r.t {
	case initproto.MsgInitReady:
		var ready initproto.InitReady
		if err := initproto.DecodeBody(r.body, &ready); err != nil {
			return ready, err
		}
		return ready, nil
	case initproto.MsgError:
		var ep initproto.ErrorPayload
		_ = initproto.DecodeBody(r.body, &ep)
		return initproto.InitReady{}, fmt.Errorf("init error %s: %s", ep.Code, ep.Message)
	default:
		return initproto.InitReady{}, fmt.Errorf("unexpected message %s before init_ready", r.t)
	}
}

// forceCleanup tears down everything after a failed Create or Destroy.
// It is idempotent and does not touch Manager maps.
func (sb *nativeSandbox) forceCleanup() {
	if sb.conn != nil {
		_ = sb.conn.Close()
	}
	if sb.cmd != nil && sb.cmd.Process != nil {
		if sb.session != nil {
			_ = sb.session.Kill()
		}
		_ = sb.cmd.Process.Kill()
		if sb.waitStarted {
			select {
			case <-sb.initDone:
			case <-time.After(3 * time.Second):
			}
		} else {
			_, _ = sb.cmd.Process.Wait()
		}
	}
	if sb.session != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := sb.session.Destroy(cctx); err != nil && !os.IsNotExist(err) {
			log.Printf("worker: sandbox=%s cleanup cgroup: %v", sb.id, err)
		}
		cancel()
		sb.session = nil
	}
	sb.cleanupStaleSessions()
	if sb.mgr != nil && sb.mgr.net != nil && sb.id != "" {
		nctx, ncancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := sb.mgr.net.Detach(nctx, sb.id); err != nil {
			log.Printf("worker: sandbox=%s cleanup network: %v", sb.id, err)
		}
		ncancel()
	}
	if sb.preMounted && sb.merged != "" {
		_ = rootfs.UnmountHostOverlay(sb.merged)
		sb.preMounted = false
	}
	if sb.volume != nil {
		if err := sb.volume.Close(); err != nil {
			log.Printf("worker: sandbox=%s cleanup disk: %v", sb.id, err)
		}
		sb.volume = nil
	}
	if sb.dir != "" {
		_ = os.RemoveAll(sb.dir)
	}
	if sb.uidSlot >= 0 {
		sb.mgr.uids.Free(sb.uidSlot)
		sb.uidSlot = -1
	}
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// limitedBuffer keeps at most max bytes of init stderr for diagnostics.
type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		b.buf.Write(p)
	}
	return n, nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TemplateNames lists template names known to this worker (for registration
// capacity).
func (m *Manager) TemplateNames() []string {
	seen := map[string]bool{}
	for name := range m.cfg.ExtraTemplates {
		seen[name] = true
	}
	if m.cfg.TemplatesDir != "" {
		if entries, err := os.ReadDir(m.cfg.TemplatesDir); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				if _, err := os.Stat(filepath.Join(m.cfg.TemplatesDir, e.Name(), "manifest.json")); err == nil {
					seen[e.Name()] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
