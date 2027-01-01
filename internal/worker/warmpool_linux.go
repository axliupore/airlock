//go:build linux

package worker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/axliupore/airlock/internal/native/cgroup"
	"github.com/axliupore/airlock/internal/native/initproto"
	"github.com/axliupore/airlock/pkg/runtime"
)

// WarmPoolStats is a snapshot of one template's warm pool.
type WarmPoolStats struct {
	Template string `json:"template"`
	Target   int    `json:"target"`
	Ready    int    `json:"ready"`
	Hits     int64  `json:"hits"`
	Misses   int64  `json:"misses"`
}

type warmPool struct {
	mgr    *Manager
	tmpl   *Template
	name   string
	target int

	wake   chan struct{}
	stopCh chan struct{}
	done   chan struct{}
	once   sync.Once

	mu    sync.Mutex
	ready []*nativeSandbox
	dead  bool

	hits   atomic.Int64
	misses atomic.Int64
}

func newWarmPool(m *Manager, tmpl *Template, target int) *warmPool {
	return &warmPool{
		mgr: m, tmpl: tmpl, name: tmpl.Name, target: target,
		wake: make(chan struct{}, 1), stopCh: make(chan struct{}), done: make(chan struct{}),
	}
}

func (p *warmPool) start() { go p.loop() }

func (p *warmPool) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *warmPool) recordHit()  { p.hits.Add(1) }
func (p *warmPool) recordMiss() { p.misses.Add(1) }

func (p *warmPool) loop() {
	defer close(p.done)
	backoff := 50 * time.Millisecond
	for {
		p.mu.Lock()
		need := p.target - len(p.ready)
		closed := p.dead
		p.mu.Unlock()
		if closed {
			p.cleanupReady()
			return
		}
		for need > 0 {
			select {
			case <-p.stopCh:
				p.cleanupReady()
				return
			default:
			}
			sb, err := p.mgr.createWarm(context.Background(), p.tmpl)
			if err != nil {
				log.Printf("worker: warm pool template=%s prewarm failed: %v", p.name, err)
				select {
				case <-p.stopCh:
					p.cleanupReady()
					return
				case <-time.After(backoff):
				}
				if backoff < time.Second {
					backoff *= 2
				}
				break
			}
			backoff = 50 * time.Millisecond
			p.mu.Lock()
			if p.dead {
				p.mu.Unlock()
				sb.forceCleanup()
				p.cleanupReady()
				return
			}
			p.ready = append(p.ready, sb)
			p.mu.Unlock()
			need--
		}
		select {
		case <-p.wake:
		case <-p.stopCh:
			p.cleanupReady()
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (p *warmPool) take() *nativeSandbox {
	for {
		p.mu.Lock()
		n := len(p.ready)
		if n == 0 {
			p.mu.Unlock()
			return nil
		}
		// LIFO: most recently warmed container is hottest.
		sb := p.ready[n-1]
		p.ready = p.ready[:n-1]
		p.mu.Unlock()
		p.signal()
		sb.mu.Lock()
		bad := sb.dead || sb.destroyed
		sb.mu.Unlock()
		if bad {
			sb.forceCleanup()
			continue
		}
		return sb
	}
}

func (p *warmPool) cleanupReady() {
	p.mu.Lock()
	ready := p.ready
	p.ready = nil
	p.mu.Unlock()
	for _, sb := range ready {
		sb.forceCleanup()
	}
}

func (p *warmPool) closeAndWait(ctx context.Context) {
	p.once.Do(func() {
		p.mu.Lock()
		p.dead = true
		p.mu.Unlock()
		close(p.stopCh)
	})
	select {
	case <-p.done:
	case <-ctx.Done():
	}
	p.cleanupReady()
}

// WarmStats returns warm pool counters for all templates.
func (m *Manager) WarmStats() []WarmPoolStats {
	out := make([]WarmPoolStats, 0, len(m.pools))
	for name, p := range m.pools {
		p.mu.Lock()
		ready := len(p.ready)
		target := p.target
		p.mu.Unlock()
		out = append(out, WarmPoolStats{
			Template: name, Target: target, Ready: ready,
			Hits: p.hits.Load(), Misses: p.misses.Load(),
		})
	}
	return out
}

// createWarm builds one pre-warmed container with temporary cgroup id
// sb-warm-<...>, waiting after init_ready for a claim + go frame.
func (m *Manager) createWarm(ctx context.Context, tmpl *Template) (*nativeSandbox, error) {
	n := m.warmSeq.Add(1)
	id := fmt.Sprintf("warm-%d-%d", os.Getpid(), n)
	res := mergeResources(runtime.Resources{}, tmpl.Resources, m.cfg.DefaultResources)
	sb := &nativeSandbox{
		mgr:          m,
		id:           id,
		spec:         runtime.Spec{ID: id, Template: tmpl.Name, Tier: runtime.TierNative},
		tmpl:         tmpl,
		resources:    res,
		uidSlot:      -1,
		warm:         true,
		warmID:       id,
		active:       make(map[string]*nativeExec),
		pending:      make(map[string]*pendingExec),
		pendingFiles: make(map[string]chan fileResp),
		initDone:     make(chan struct{}),
	}
	m.mu.Lock()
	m.creating[id] = true
	m.mu.Unlock()
	err := sb.prepare(ctx)
	m.mu.Lock()
	delete(m.creating, id)
	m.mu.Unlock()
	if err != nil {
		sb.forceCleanup()
		return nil, err
	}
	return sb, nil
}

// claim binds a warm container to a sandbox spec: creates sb-<id>/init, moves
// the init host pid there, removes the old sb-warm-* cgroup, then sends go
// with per-sandbox overrides.
func (sb *nativeSandbox) claim(ctx context.Context, spec runtime.Spec, res runtime.Resources) error {
	sb.mu.Lock()
	bad := sb.dead || sb.destroyed
	sb.mu.Unlock()
	if bad {
		return errors.New("warm container is no longer alive")
	}
	m := sb.mgr
	newSess, err := m.cg.CreateSession(spec.ID, cgroup.Resources{
		CPUMilli: res.CPUMilli, MemoryBytes: res.MemoryBytes, PidsLimit: res.PidsLimit,
	})
	if err != nil {
		return err
	}
	if err := newSess.AddInit(sb.cmd.Process.Pid); err != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = newSess.Destroy(cctx)
		cancel()
		return err
	}
	oldSess := sb.session
	sb.mu.Lock()
	sb.id = spec.ID
	sb.spec = spec
	sb.resources = res
	sb.session = newSess
	sb.warm = false
	sb.mu.Unlock()

	if oldSess != nil {
		// The init process now lives in sb-<id>/init, but its cgroup
		// namespace still pins sb-warm-* as its root. Keep the old session
		// tracked and remove it after the claimed sandbox (and its
		// cgroupns) is gone.
		sb.mu.Lock()
		sb.staleSessions = append(sb.staleSessions, oldSess)
		sb.mu.Unlock()
	}

	if err := sb.attachNetwork(ctx); err != nil {
		return fmt.Errorf("worker: attach network after warm claim: %w", err)
	}
	claimStart := time.Now()
	goMsg := initproto.Go{
		SandboxID: spec.ID,
		Hostname:  sandboxHostname(spec.ID),
		Env:       copyStringMap(spec.Env),
		Workdir:   spec.Workdir,
	}
	if err := sb.conn.Send(initproto.MsgGo, goMsg); err != nil {
		return fmt.Errorf("worker: send go after warm claim: %w", err)
	}
	sb.coldStart = time.Since(claimStart)
	log.Printf("worker: sandbox=%s claimed warm claim=%s", spec.ID, sb.coldStart.Round(time.Millisecond))
	return nil
}
