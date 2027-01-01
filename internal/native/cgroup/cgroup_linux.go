//go:build linux

// Package cgroup manages the cgroup v2 hierarchy used by native sandboxes.
//
//	/sys/fs/cgroup/airlock.slice/worker-<id>/
//	└── sb-<sandbox_id>/          session parent (no processes, holds limits)
//	    ├── init/                __init (PID 1 of the sandbox pidns)
//	    └── exec-<exec_id>/      one per running exec
package cgroup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Resources are session-level limits.
type Resources struct {
	CPUMilli    int64
	MemoryBytes int64
	PidsLimit   int64
}

// Stats is a point-in-time usage sample.
type Stats struct {
	CPUUsec       int64
	MemoryCurrent int64
	MemoryPeak    int64
	PidsCurrent   int64
	PidsPeak      int64
	OOMKills      int64
}

// Events holds memory.events(.local) counters for one cgroup.
// Max/OOM/OOMKill/OOMGroupKill come from memory.events.local when available
// (events charged to this cgroup itself, not inherited from descendants).
type Events struct {
	Max          int64
	OOM          int64
	OOMKill      int64
	OOMGroupKill int64
}

// Manager owns the worker's slice / worker cgroup hierarchy.
type Manager struct {
	Root       string
	WorkerName string
}

// NewManager creates a Manager for root (e.g. /sys/fs/cgroup/airlock.slice)
// and worker name (e.g. worker-dev).
func NewManager(root, workerName string) (*Manager, error) {
	if root == "" || workerName == "" {
		return nil, errors.New("cgroup: root and worker name are required")
	}
	if strings.ContainsAny(workerName, "/\x00") || workerName == "." || workerName == ".." {
		return nil, fmt.Errorf("cgroup: invalid worker name %q", workerName)
	}
	return &Manager{Root: filepath.Clean(root), WorkerName: workerName}, nil
}

// WorkerPath is the per-worker parent cgroup path.
func (m *Manager) WorkerPath() string { return filepath.Join(m.Root, m.WorkerName) }

// EnsureWorker creates the root and worker cgroups and enables controllers
// required by descendants.
func (m *Manager) EnsureWorker() error {
	if err := os.MkdirAll(m.Root, 0o755); err != nil {
		return fmt.Errorf("cgroup: mkdir %s: %w", m.Root, err)
	}
	// Enable controllers in the parent of our root (usually the cgroup2 root).
	if err := enableControllers(filepath.Dir(m.Root), []string{"memory", "cpu", "pids", "io"}, []string{"memory", "cpu", "pids"}); err != nil {
		return fmt.Errorf("cgroup: enable controllers in %s: %w", filepath.Dir(m.Root), err)
	}
	if err := os.MkdirAll(m.WorkerPath(), 0o755); err != nil {
		return fmt.Errorf("cgroup: mkdir %s: %w", m.WorkerPath(), err)
	}
	if err := enableControllers(m.Root, []string{"memory", "cpu", "pids", "io"}, []string{"memory", "cpu", "pids"}); err != nil {
		return fmt.Errorf("cgroup: enable controllers in %s: %w", m.Root, err)
	}
	if err := enableControllers(m.WorkerPath(), []string{"memory", "cpu", "pids"}, []string{"memory", "cpu", "pids"}); err != nil {
		return fmt.Errorf("cgroup: enable controllers in %s: %w", m.WorkerPath(), err)
	}
	return nil
}

var errControllerUnavailable = errors.New("controller unavailable")

// enableControllers enables wanted controllers in dir/cgroup.subtree_control.
// optional controllers that are not available are ignored; required ones fail.
func enableControllers(dir string, wanted, required []string) error {
	avail, err := readControllerSet(filepath.Join(dir, "cgroup.controllers"))
	if err != nil {
		return err
	}
	var missing []string
	for _, c := range wanted {
		if !avail[c] {
			continue
		}
		cur, err := readControllerSet(filepath.Join(dir, "cgroup.subtree_control"))
		if err != nil {
			return err
		}
		if !cur[c] {
			missing = append(missing, c)
		}
	}
	for _, c := range required {
		if !avail[c] {
			return fmt.Errorf("%w: %s in %s/cgroup.controllers", errControllerUnavailable, c, dir)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	var parts []string
	for _, c := range missing {
		parts = append(parts, "+"+c)
	}
	return writeFile(filepath.Join(dir, "cgroup.subtree_control"), strings.Join(parts, " "))
}

func readControllerSet(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool)
	for _, f := range strings.Fields(string(b)) {
		set[f] = true
	}
	return set, nil
}

func writeFile(path, value string) error {
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		return fmt.Errorf("write %s=%q: %w", path, value, err)
	}
	return nil
}

// Session is the sb-<id> session parent cgroup and its init/ child.
type Session struct {
	Path     string
	InitPath string
	Res      Resources
}

// CreateSession creates sb-<id> (no processes), enables controllers, creates
// init/ and writes the session limits.
func (m *Manager) CreateSession(id string, r Resources) (*Session, error) {
	if err := validateID(id); err != nil {
		return nil, fmt.Errorf("cgroup: invalid sandbox id: %w", err)
	}
	if err := m.EnsureWorker(); err != nil {
		return nil, err
	}
	sbPath := filepath.Join(m.WorkerPath(), "sb-"+id)
	if err := os.Mkdir(sbPath, 0o755); err != nil {
		return nil, fmt.Errorf("cgroup: mkdir %s: %w", sbPath, err)
	}
	cleanup := func() { _ = os.Remove(sbPath) }
	if err := enableControllers(sbPath, []string{"memory", "cpu", "pids", "io"}, []string{"memory", "cpu", "pids"}); err != nil {
		cleanup()
		return nil, fmt.Errorf("cgroup: enable controllers in %s: %w", sbPath, err)
	}
	s := &Session{Path: sbPath, InitPath: filepath.Join(sbPath, "init"), Res: r}
	if err := os.Mkdir(s.InitPath, 0o755); err != nil {
		cleanup()
		return nil, fmt.Errorf("cgroup: mkdir %s: %w", s.InitPath, err)
	}
	if err := s.applyLimits(); err != nil {
		_ = os.Remove(s.InitPath)
		cleanup()
		return nil, err
	}
	return s, nil
}

func (s *Session) applyLimits() error {
	if s.Res.MemoryBytes > 0 {
		if err := writeFile(filepath.Join(s.Path, "memory.max"), strconv.FormatInt(s.Res.MemoryBytes, 10)); err != nil {
			return err
		}
		// Best effort: swap may be disabled on kernels without swap accounting.
		if _, err := os.Stat(filepath.Join(s.Path, "memory.swap.max")); err == nil {
			if err := writeFile(filepath.Join(s.Path, "memory.swap.max"), "0"); err != nil {
				return err
			}
		}
	}
	if s.Res.CPUMilli > 0 {
		quota := s.Res.CPUMilli * 100 // 1000 millicpu -> 100000us per 100000us period
		if err := writeFile(filepath.Join(s.Path, "cpu.max"), fmt.Sprintf("%d 100000", quota)); err != nil {
			return err
		}
	}
	if s.Res.PidsLimit > 0 {
		if err := writeFile(filepath.Join(s.Path, "pids.max"), strconv.FormatInt(s.Res.PidsLimit, 10)); err != nil {
			return err
		}
	}
	return nil
}

// UpdateResources rewrites session limits (used when claiming warm sandboxes).
func (s *Session) UpdateResources(r Resources) error {
	s.Res = r
	return s.applyLimits()
}

// AddInit moves the init host pid into sb-<id>/init/cgroup.procs.
func (s *Session) AddInit(pid int) error {
	return writePid(filepath.Join(s.InitPath, "cgroup.procs"), pid)
}

// ExecPath returns the cgroup path for an exec id.
func (s *Session) ExecPath(execID string) string {
	return filepath.Join(s.Path, "exec-"+execID)
}

// ExecGroup is one per-exec child cgroup.
type ExecGroup struct {
	Path        string
	Parent      string
	MemoryLimit int64
	PidsLimit   int64
}

// CreateExec creates exec-<exec_id> with a memory.max strictly lower than the
// session limit so single-exec OOM is attributed to the child cgroup, and
// enables memory.oom.group=1.
func (s *Session) CreateExec(execID string) (*ExecGroup, error) {
	if err := validateID(execID); err != nil {
		return nil, fmt.Errorf("cgroup: invalid exec id: %w", err)
	}
	path := s.ExecPath(execID)
	if err := os.Mkdir(path, 0o755); err != nil {
		return nil, fmt.Errorf("cgroup: mkdir %s: %w", path, err)
	}
	eg := &ExecGroup{Path: path, Parent: s.Path}
	if s.Res.PidsLimit > 0 {
		// Keep headroom for __init's Go runtime threads and concurrent execs;
		// a fork bomb inside one exec hits exec-<id>/pids.max before the
		// session pids.max, so the session stays controllable.
		limit := execPidsLimit(s.Res.PidsLimit)
		if limit > 0 && limit < s.Res.PidsLimit {
			if err := writeFile(filepath.Join(path, "pids.max"), strconv.FormatInt(limit, 10)); err != nil {
				_ = os.Remove(path)
				return nil, err
			}
			eg.PidsLimit = limit
		}
	}
	if s.Res.MemoryBytes > 0 {
		limit := execMemoryLimit(s.Res.MemoryBytes)
		if limit > 0 && limit < s.Res.MemoryBytes {
			if err := writeFile(filepath.Join(path, "memory.max"), strconv.FormatInt(limit, 10)); err != nil {
				_ = os.Remove(path)
				return nil, err
			}
			eg.MemoryLimit = limit
		}
		// memory.oom.group=1 kills the whole exec subtree on OOM.
		if _, err := os.Stat(filepath.Join(path, "memory.oom.group")); err == nil {
			if err := writeFile(filepath.Join(path, "memory.oom.group"), "1"); err != nil {
				_ = os.Remove(path)
				return nil, err
			}
		}
	}
	return eg, nil
}

// execPidsLimit returns a per-exec pids.max strictly below the session limit,
// reserving headroom for __init (Go runtime threads) and other execs.
func execPidsLimit(session int64) int64 {
	if session <= 0 {
		return 0
	}
	reserve := session / 2
	if reserve > 16 {
		reserve = 16
	}
	if reserve < 1 {
		reserve = 1
	}
	limit := session - reserve
	if limit < 1 {
		limit = 1
	}
	return limit
}

// execMemoryLimit returns a limit strictly below the session memory.max,
// reserving headroom for __init and concurrent execs (90% or minus 16 MiB).
func execMemoryLimit(sessionBytes int64) int64 {
	limit := sessionBytes * 9 / 10
	if alt := sessionBytes - 16<<20; alt > 0 && alt < limit {
		limit = alt
	}
	if limit <= 0 {
		limit = sessionBytes / 2
	}
	if limit < 4096 {
		limit = sessionBytes - 4096
	}
	if limit <= 0 || limit >= sessionBytes {
		// Session too small to isolate; fall back to no child override.
		return 0
	}
	return limit
}

// AddProc writes pid into exec-<id>/cgroup.procs.
func (g *ExecGroup) AddProc(pid int) error {
	return writePid(filepath.Join(g.Path, "cgroup.procs"), pid)
}

// Kill issues cgroup.kill on the subtree.
func (g *ExecGroup) Kill() error { return killPath(g.Path) }

// Session Kill issues cgroup.kill on the whole session subtree.
func (s *Session) Kill() error { return killPath(s.Path) }

func killPath(path string) error {
	if err := writeFile(filepath.Join(path, "cgroup.kill"), "1"); err == nil {
		return nil
	} else if _, statErr := os.Stat(filepath.Join(path, "cgroup.kill")); statErr == nil {
		return err
	}
	// Kernel < 5.14 fallback: kill every pid in this cgroup and all
	// descendants (cgroup.procs is not recursive).
	var pids []int
	_ = filepath.WalkDir(path, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() || d.Name() != "cgroup.procs" {
			return nil
		}
		if got, perr := readPids(p); perr == nil {
			pids = append(pids, got...)
		}
		return nil
	})
	for _, pid := range pids {
		_ = unix.Kill(pid, unix.SIGKILL)
	}
	return nil
}

// Stats reads usage from a cgroup directory.
func readStats(path string) (Stats, error) {
	var st Stats
	if v, err := readKeyedUint(filepath.Join(path, "cpu.stat"), "usage_usec"); err == nil {
		st.CPUUsec = int64(v)
	}
	if v, err := readUint(filepath.Join(path, "memory.current")); err == nil {
		st.MemoryCurrent = int64(v)
	}
	if v, err := readUint(filepath.Join(path, "memory.peak")); err == nil {
		st.MemoryPeak = int64(v)
	}
	if v, err := readUint(filepath.Join(path, "pids.current")); err == nil {
		st.PidsCurrent = int64(v)
	}
	if v, err := readUint(filepath.Join(path, "pids.peak")); err == nil {
		st.PidsPeak = int64(v)
	}
	if v, err := readKeyedUint(filepath.Join(path, "memory.events"), "oom_kill"); err == nil {
		st.OOMKills = int64(v)
	}
	return st, nil
}

func (g *ExecGroup) Stats() (Stats, error) { return readStats(g.Path) }
func (s *Session) Stats() (Stats, error)   { return readStats(s.Path) }

// Events returns memory event counters charged to this cgroup itself.
// memory.events is hierarchical (includes descendant events), so attribution
// uses memory.events.local when available; otherwise we fall back.
func readEvents(path string) (Events, error) {
	b, err := os.ReadFile(filepath.Join(path, "memory.events.local"))
	if err != nil {
		b, err = os.ReadFile(filepath.Join(path, "memory.events"))
		if err != nil {
			return Events{}, err
		}
	}
	var ev Events
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		v, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "max":
			ev.Max = v
		case "oom":
			ev.OOM = v
		case "oom_kill":
			ev.OOMKill = v
		case "oom_group_kill":
			ev.OOMGroupKill = v
		}
	}
	return ev, nil
}

func (g *ExecGroup) Events() (Events, error) { return readEvents(g.Path) }
func (s *Session) Events() (Events, error)   { return readEvents(s.Path) }

// Freeze sets cgroup.freeze on the session subtree.
func (s *Session) Freeze(freeze bool) error {
	v := "0"
	if freeze {
		v = "1"
	}
	if err := writeFile(filepath.Join(s.Path, "cgroup.freeze"), v); err != nil {
		return err
	}
	if !freeze {
		return nil
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if frozen, err := readKeyedUint(filepath.Join(s.Path, "cgroup.events"), "frozen"); err == nil && frozen == 1 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cgroup: %s did not freeze", s.Path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Populated reports whether any process lives in the cgroup subtree.
func populated(path string) (bool, error) {
	v, err := readKeyedUint(filepath.Join(path, "cgroup.events"), "populated")
	if err != nil {
		// Fall back to cgroup.procs.
		pids, perr := readPids(filepath.Join(path, "cgroup.procs"))
		if perr != nil {
			return false, err
		}
		return len(pids) > 0, nil
	}
	return v != 0, nil
}

// WaitEmpty waits until the cgroup and its descendants have no processes.
func WaitEmpty(ctx context.Context, path string) error {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		pop, err := populated(path)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !pop {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("cgroup: %s still populated: %w", path, ctx.Err())
		case <-ticker.C:
		}
	}
}

// Remove removes an empty cgroup directory.
func (g *ExecGroup) Remove() error {
	if err := os.Remove(g.Path); err != nil {
		return fmt.Errorf("cgroup: rmdir %s: %w", g.Path, err)
	}
	return nil
}

// KillAndRemove kills the exec cgroup, waits for it to drain, and removes it.
func (g *ExecGroup) KillAndRemove(ctx context.Context) error {
	if err := g.Kill(); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := WaitEmpty(ctx, g.Path); err != nil {
		return err
	}
	if err := g.Remove(); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// RemoveEmpty removes an empty session cgroup (init/ + sb-<id>) without
// signaling processes. Used when a warm container's init has been moved into
// its new sb-<sandbox_id>/init cgroup during claim.
func (s *Session) RemoveEmpty() error {
	initPath := filepath.Join(s.Path, "init")
	if err := os.Remove(initPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cgroup: rmdir %s: %w", initPath, err)
	}
	if err := os.Remove(s.Path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cgroup: rmdir %s: %w", s.Path, err)
	}
	return nil
}

// Destroy kills the whole session subtree, waits for it to drain, removes
// remaining child cgroups and finally sb-<id>.
func (s *Session) Destroy(ctx context.Context) error {
	if _, err := os.Stat(s.Path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := s.Kill(); err != nil {
		return err
	}
	if err := WaitEmpty(ctx, s.Path); err != nil {
		return err
	}
	entries, err := os.ReadDir(s.Path)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				if err := os.Remove(filepath.Join(s.Path, e.Name())); err != nil && !os.IsNotExist(err) {
					return fmt.Errorf("cgroup: rmdir child %s: %w", e.Name(), err)
				}
			}
		}
	}
	if err := os.Remove(s.Path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cgroup: rmdir %s: %w", s.Path, err)
	}
	return nil
}

func validateID(id string) error {
	if id == "" {
		return errors.New("empty id")
	}
	if len(id) > 64 {
		return errors.New("id too long")
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return fmt.Errorf("forbidden character %q", r)
		}
	}
	return nil
}

func writePid(path string, pid int) error {
	if pid <= 0 {
		return fmt.Errorf("cgroup: invalid pid %d", pid)
	}
	if err := writeFile(path, strconv.Itoa(pid)); err != nil {
		return err
	}
	return nil
}

func readPids(path string) ([]int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, f := range strings.Fields(string(b)) {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil, fmt.Errorf("parse pid %q: %w", f, err)
		}
		pids = append(pids, n)
	}
	return pids, nil
}

func readUint(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(b))
	if s == "max" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse uint %q: %w", s, err)
	}
	return v, nil
}

func readKeyedUint(path, key string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == key {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("parse %s=%q: %w", key, fields[1], err)
			}
			return v, nil
		}
	}
	return 0, fmt.Errorf("key %s not found in %s", key, path)
}
