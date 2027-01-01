//go:build linux

package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/token"
	pegress "github.com/axliupore/airlock/internal/egress"
	"github.com/axliupore/airlock/internal/obs"
)

// AgentConfig configures the worker's CP registration/heartbeat/reconcile loop.
type AgentConfig struct {
	CPURL             string
	WorkerID          string
	Endpoint          string
	Version           string
	BootstrapToken    string
	HeartbeatInterval time.Duration
	ReconcileInterval time.Duration
	LeaseTTL          time.Duration
	// StateDir is where the per-worker enrollment secret (returned once by
	// the CP on first registration) is persisted so worker restarts can
	// re-register without the shared bootstrap token being sufficient.
	StateDir string
	// EnrollmentSecretFile overrides the enrollment-secret location. When
	// empty the secret is stored under StateDir, which may be a tmpfs; set
	// this to a persistent path so a reboot does not strand the worker.
	EnrollmentSecretFile string
	CPUMilli             int64
	MemoryBytes          int64
	MaxSandboxes         int64
	Templates            []string
	Client               *http.Client
	Logger               *slog.Logger
}

func (c AgentConfig) withDefaults() AgentConfig {
	if c.HeartbeatInterval == 0 {
		c.HeartbeatInterval = 2 * time.Second
	}
	if c.ReconcileInterval == 0 {
		c.ReconcileInterval = 2 * time.Second
	}
	if c.LeaseTTL == 0 {
		c.LeaseTTL = 15 * time.Second
	}
	if c.CPUMilli == 0 {
		c.CPUMilli = 4000
	}
	if c.MemoryBytes == 0 {
		c.MemoryBytes = 8 << 30
	}
	if c.MaxSandboxes == 0 {
		c.MaxSandboxes = 100
	}
	return c
}

type agentLease struct {
	epoch       int64
	lastRenewed time.Time
}

// Agent is the worker-side client for CP registration, heartbeat, reconcile
// and exec callbacks. It also enforces local lease expiry (self-destruct when
// the CP is unreachable or does not renew a lease).
type Agent struct {
	cfg    AgentConfig
	mgr    *Manager
	server *Server
	client *http.Client

	mu           sync.Mutex
	token        string
	verifier     *token.Verifier
	leases       map[string]agentLease
	failures     []execsvc.ReconcileFailure
	registered   bool
	enrollSecret string
}

// NewAgent creates an Agent and installs it as the server's ControlClient.
func NewAgent(mgr *Manager, server *Server, cfg AgentConfig) *Agent {
	cfg = cfg.withDefaults()
	if cfg.WorkerID == "" {
		cfg.WorkerID = server.ID()
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = server.Endpoint()
	}
	if cfg.Templates == nil {
		cfg.Templates = mgr.TemplateNames()
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Timeout: 10 * time.Second,
			// Never follow redirects from the control plane (or to it).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	a := &Agent{cfg: cfg, mgr: mgr, server: server, client: client, leases: make(map[string]agentLease)}
	if server.getControl() == nil {
		server.SetControl(a)
	}
	return a
}

// WorkerToken returns the current short-lived worker agent token (for tests).
func (a *Agent) WorkerToken() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.token
}

type cpErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (a *Agent) doRaw(ctx context.Context, method, path, bearer string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.cfg.CPURL, "/")+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("X-Request-Id", newAgentRequestID())
	obs.InjectTraceparent(ctx, req.Header)
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, raw, nil
}

func newAgentRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

// workerPost sends a worker-authenticated request to CP, refreshing the
// short-lived internal token once on 401 by re-registering with bootstrap.
func (a *Agent) workerPost(ctx context.Context, method, path string, body, out any) error {
	do := func() (int, []byte, error) {
		a.mu.Lock()
		tok := a.token
		a.mu.Unlock()
		return a.doRaw(ctx, method, path, tok, body)
	}
	status, raw, err := do()
	if err == nil && status == http.StatusUnauthorized {
		if rerr := a.Register(ctx); rerr == nil {
			status, raw, err = do()
		}
	}
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		var eb cpErrorBody
		_ = json.Unmarshal(raw, &eb)
		msg := eb.Message
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return fmt.Errorf("cp %s %s: status %d: %s: %s", method, path, status, eb.Code, msg)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("cp %s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

// Register registers this worker with the CP using the bootstrap token and
// stores the returned short-lived worker token + CP verifying key.
func (a *Agent) Register(ctx context.Context) error {
	capRaw, _ := json.Marshal(map[string]any{
		"cpu_milli": a.cfg.CPUMilli, "memory_bytes": a.cfg.MemoryBytes,
		"max_sandboxes": a.cfg.MaxSandboxes, "templates": a.cfg.Templates,
	})
	req := execsvc.RegisterRequest{ID: a.cfg.WorkerID, Endpoint: a.cfg.Endpoint, Version: a.cfg.Version, Capacity: capRaw, Secret: a.loadEnrollmentSecret()}
	status, raw, err := a.doRaw(ctx, http.MethodPost, "/internal/workers/register", a.cfg.BootstrapToken, req)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		var eb cpErrorBody
		_ = json.Unmarshal(raw, &eb)
		return fmt.Errorf("cp register: status %d: %s: %s", status, eb.Code, eb.Message)
	}
	var resp execsvc.RegisterResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("cp register: decode response: %w", err)
	}
	pub, err := token.ParsePublicKeyBase64(resp.PublicKey)
	if err != nil {
		return fmt.Errorf("cp register: public key: %w", err)
	}
	verifier, err := token.NewVerifier(pub)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.token = resp.InternalToken
	a.verifier = verifier
	a.registered = true
	a.mu.Unlock()
	if resp.EnrollmentSecret != "" {
		a.mu.Lock()
		a.enrollSecret = resp.EnrollmentSecret
		a.mu.Unlock()
		if err := a.persistEnrollmentSecret(resp.EnrollmentSecret); err != nil {
			return fmt.Errorf("cp register: persist enrollment secret: %w", err)
		}
	}
	a.server.SetVerifier(verifier)
	return nil
}

func (a *Agent) enrollmentSecretPath() string {
	if a.cfg.EnrollmentSecretFile != "" {
		p := a.cfg.EnrollmentSecretFile
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
		return p
	}
	if a.cfg.StateDir == "" {
		return ""
	}
	return filepath.Join(a.cfg.StateDir, "worker-enrollment.secret")
}

// loadEnrollmentSecret returns the persisted (or in-memory) per-worker secret.
func (a *Agent) loadEnrollmentSecret() string {
	if p := a.enrollmentSecretPath(); p != "" {
		if raw, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(raw)); s != "" {
				return s
			}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.enrollSecret
}

// persistEnrollmentSecret stores the enrollment secret with 0600 permissions
// via an atomic rename. A persistence failure is surfaced to the caller.
func (a *Agent) persistEnrollmentSecret(secret string) error {
	p := a.enrollmentSecretPath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(secret+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (a *Agent) removeLease(id string) {
	a.mu.Lock()
	delete(a.leases, id)
	a.mu.Unlock()
}

func (a *Agent) recordFailure(f execsvc.ReconcileFailure) {
	a.mu.Lock()
	a.failures = append(a.failures, f)
	a.mu.Unlock()
}

func (a *Agent) destroyLocal(ctx context.Context, id string) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := a.server.DestroyLocal(dctx, id); err != nil {
		log.Printf("worker: agent destroy local %s: %v", id, err)
	}
	a.removeLease(id)
	if a.server != nil {
		a.server.metrics.Inc("airlock_gc_actions_total", "GC actions", obs.Labels{"kind": "lease_fencing"})
	}
}

// expireLocalLeases destroys sandboxes whose lease has not been renewed
// within LeaseTTL (local TTL fallback when CP is unreachable).
func (a *Agent) expireLocalLeases(ctx context.Context, now time.Time) {
	a.mu.Lock()
	var expired []string
	for id, ls := range a.leases {
		if now.Sub(ls.lastRenewed) > a.cfg.LeaseTTL {
			expired = append(expired, id)
			delete(a.leases, id)
		}
	}
	a.mu.Unlock()
	for _, id := range expired {
		log.Printf("worker: lease expired locally for %s; destroying (fencing)", id)
		a.destroyLocal(ctx, id)
	}
}

// HeartbeatOnce sends one heartbeat, renews leases with epoch, and destroys
// local sandboxes absent from the renewed set (fencing).
func (a *Agent) HeartbeatOnce(ctx context.Context) (execsvc.HeartbeatResponse, error) {
	now := time.Now()
	local := a.server.LocalSandboxes()
	refs := make(map[string]int64, len(local))
	a.mu.Lock()
	for id, ls := range local {
		refs[id] = ls.Epoch
		if _, ok := a.leases[id]; !ok {
			a.leases[id] = agentLease{epoch: ls.Epoch, lastRenewed: now}
		}
	}
	// prune leases for sandboxes no longer local
	for id := range a.leases {
		if _, ok := local[id]; !ok {
			delete(a.leases, id)
		}
	}
	a.mu.Unlock()

	warm := map[string]int{}
	for _, st := range a.mgr.WarmStats() {
		warm[st.Template] = st.Ready
	}
	req := execsvc.HeartbeatRequest{Warm: warm, SandboxIDsWithEpoch: refs}
	var resp execsvc.HeartbeatResponse
	if err := a.workerPost(ctx, http.MethodPost, "/internal/workers/"+a.cfg.WorkerID+"/heartbeat", req, &resp); err != nil {
		a.expireLocalLeases(ctx, now)
		return resp, err
	}
	renewed := make(map[string]bool, len(resp.RenewedSandboxIDs))
	for _, id := range resp.RenewedSandboxIDs {
		renewed[id] = true
	}
	a.mu.Lock()
	for id := range refs {
		if renewed[id] {
			ls := a.leases[id]
			ls.lastRenewed = now
			a.leases[id] = ls
		}
	}
	a.mu.Unlock()
	for id := range refs {
		if !renewed[id] {
			log.Printf("worker: lease not renewed for %s (worker/epoch mismatch or deleted); destroying locally (fencing)", id)
			a.destroyLocal(ctx, id)
		}
	}
	return resp, nil
}

// ReconcileOnce reports local sandboxes and applies the CP desired set:
// destroys extras/old epochs, rebuilds missing creating sandboxes, reports
// failures, and runs a residual GC scan.
func (a *Agent) ReconcileOnce(ctx context.Context) error {
	local := a.server.LocalSandboxes()
	actual := make(map[string]execsvc.ReconcileActual, len(local))
	for id, ls := range local {
		actual[id] = execsvc.ReconcileActual{Epoch: ls.Epoch, State: ls.State}
	}
	a.mu.Lock()
	failures := a.failures
	a.failures = nil
	a.mu.Unlock()
	req := execsvc.ReconcileRequest{Sandboxes: actual, Failed: failures, CachedLayers: a.mgr.ListCachedLayers()}
	var resp execsvc.ReconcileResponse
	if err := a.workerPost(ctx, http.MethodPost, "/internal/workers/"+a.cfg.WorkerID+"/reconcile", req, &resp); err != nil {
		// keep failures for the next attempt
		a.mu.Lock()
		a.failures = append(failures, a.failures...)
		a.mu.Unlock()
		return err
	}
	for _, id := range resp.Delete {
		log.Printf("worker: reconcile destroy local extra/old sandbox %s", id)
		a.destroyLocal(ctx, id)
	}
	for _, digest := range resp.DeleteLayers {
		if err := a.mgr.RemoveSnapshotLayer(digest); err != nil {
			log.Printf("worker: reconcile remove cached snapshot layer %s: %v", digest, err)
		}
	}
	for _, cr := range resp.Create {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := a.server.CreateLocal(cctx, cr.SandboxID, cr.Epoch, cr.Spec, cr.SnapshotDigest)
		cancel()
		if err != nil {
			log.Printf("worker: reconcile create %s failed: %v", cr.SandboxID, err)
			a.recordFailure(execsvc.ReconcileFailure{SandboxID: cr.SandboxID, Epoch: cr.Epoch, Error: err.Error()})
			continue
		}
		a.mu.Lock()
		a.leases[cr.SandboxID] = agentLease{epoch: cr.Epoch, lastRenewed: time.Now()}
		a.mu.Unlock()
	}
	// Clean residual dirs/cgroups not owned by active or warm containers.
	if err := a.mgr.GC(ctx, nil); err != nil {
		log.Printf("worker: reconcile GC scan: %v", err)
	}
	if a.server != nil {
		a.server.metrics.Inc("airlock_gc_actions_total", "GC actions", obs.Labels{"kind": "reconcile_scan"})
	}
	return nil
}

// Run performs initial GC + registration, then runs heartbeat, reconcile and
// local lease-expiry loops until ctx is canceled.
func (a *Agent) Run(ctx context.Context) error {
	_ = a.mgr.GC(ctx, nil)
	backoff := 200 * time.Millisecond
	for {
		if err := a.Register(ctx); err == nil {
			break
		} else {
			log.Printf("worker: register with CP failed: %v (retrying in %s)", err, backoff)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 2*time.Second {
			backoff *= 2
		}
	}
	_, _ = a.HeartbeatOnce(ctx)
	_ = a.ReconcileOnce(ctx)

	hb := time.NewTicker(a.cfg.HeartbeatInterval)
	rec := time.NewTicker(a.cfg.ReconcileInterval)
	leaseTick := time.NewTicker(500 * time.Millisecond)
	defer hb.Stop()
	defer rec.Stop()
	defer leaseTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-hb.C:
			if _, err := a.HeartbeatOnce(ctx); err != nil {
				log.Printf("worker: heartbeat failed: %v", err)
			}
		case <-rec.C:
			if err := a.ReconcileOnce(ctx); err != nil {
				log.Printf("worker: reconcile failed: %v", err)
			}
		case <-leaseTick.C:
			a.expireLocalLeases(ctx, time.Now())
		}
	}
}

// Review calls CP POST /internal/review (placeholder allow guardrail).
func (a *Agent) Review(ctx context.Context, req execsvc.ReviewRequest) (execsvc.ReviewResponse, error) {
	var resp execsvc.ReviewResponse
	err := a.workerPost(ctx, http.MethodPost, "/internal/review", req, &resp)
	return resp, err
}

// ReportExec calls CP POST /internal/execs to persist the exec record.
func (a *Agent) ReportExec(ctx context.Context, rec execsvc.ExecRecord) error {
	var out map[string]any
	return a.workerPost(ctx, http.MethodPost, "/internal/execs", rec, &out)
}

// EgressPolicy asks CP for the effective per-sandbox egress policy.
func (a *Agent) EgressPolicy(ctx context.Context, sandboxID string) (pegress.Policy, error) {
	var resp execsvc.EgressResolveResponse
	err := a.workerPost(ctx, http.MethodPost, "/internal/egress/resolve",
		execsvc.EgressResolveRequest{SandboxID: sandboxID}, &resp)
	return resp.Policy, err
}

// ReportEgressEvent reports one proxy audit/metering event to CP.
func (a *Agent) ReportEgressEvent(ctx context.Context, ev pegress.Event) error {
	var out map[string]any
	return a.workerPost(ctx, http.MethodPost, "/internal/egress/events",
		execsvc.EgressEventRequest{Event: ev}, &out)
}
