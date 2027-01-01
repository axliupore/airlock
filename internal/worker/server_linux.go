//go:build linux

package worker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/token"
	"github.com/axliupore/airlock/internal/obs"
	"github.com/axliupore/airlock/pkg/runtime"
)

// ControlClient is the worker->CP callback interface used by WS exec (review
// placeholder + exec reporting). *Agent implements it.
type ControlClient interface {
	Review(ctx context.Context, req execsvc.ReviewRequest) (execsvc.ReviewResponse, error)
	ReportExec(ctx context.Context, rec execsvc.ExecRecord) error
}

// ServerConfig configures the worker HTTP server.
type ServerConfig struct {
	ID       string
	Endpoint string
	Version  string
	Logger   *slog.Logger
}

// Server exposes the worker public WS exec endpoint and internal CP APIs.
type Server struct {
	mgr     *Manager
	cfg     ServerConfig
	metrics *obs.Registry
	logger  *slog.Logger

	mu       sync.Mutex
	epochs   map[string]int64
	creates  map[string]*createOp
	verifier *token.Verifier
	control  ControlClient
	ports    *portManager
}

type createOp struct {
	done chan struct{}
	err  error
}

// NewServer creates a worker HTTP server around a Manager.
func NewServer(mgr *Manager, cfg ServerConfig) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	if cfg.ID == "" {
		cfg.ID = mgr.cfg.WorkerName
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = "http://127.0.0.1:9091"
	}
	reg := obs.NewRegistry()
	reg.RegisterGauge("airlock_warm_pool_ready", "Warm containers ready")
	reg.RegisterGauge("airlock_sandboxes_active", "Active sandboxes on this worker")
	reg.RegisterCounter("airlock_exec_total", "Execs by reason")
	s := &Server{mgr: mgr, cfg: cfg, metrics: reg, logger: cfg.Logger, epochs: make(map[string]int64), creates: make(map[string]*createOp), ports: newPortManager()}
	return s
}

// SetVerifier installs the CP verifying key (from worker registration).
func (s *Server) SetVerifier(v *token.Verifier) {
	s.mu.Lock()
	s.verifier = v
	s.mu.Unlock()
}

// SetControl installs the control-plane callback client used by WS exec.
func (s *Server) SetControl(c ControlClient) {
	s.mu.Lock()
	s.control = c
	s.mu.Unlock()
}

// Metrics returns the worker metrics registry.
func (s *Server) Metrics() *obs.Registry { return s.metrics }

// ID returns the configured worker id.
func (s *Server) ID() string { return s.cfg.ID }

// Endpoint returns the advertised worker URL.
func (s *Server) Endpoint() string { return s.cfg.Endpoint }

func (s *Server) getVerifier() *token.Verifier {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifier
}

func (s *Server) getControl() ControlClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.control
}

// LocalSandbox is one locally running sandbox observed by the agent.
type LocalSandbox struct {
	ID       string `json:"id"`
	Epoch    int64  `json:"epoch"`
	State    string `json:"state"`
	Template string `json:"template,omitempty"`
}

func (s *Server) lookupSandbox(id string) *nativeSandbox {
	s.mgr.mu.Lock()
	defer s.mgr.mu.Unlock()
	return s.mgr.sandboxes[id]
}

func (s *Server) epochFor(id string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epochs[id]
}

func (s *Server) setEpoch(id string, epoch int64) {
	s.mu.Lock()
	s.epochs[id] = epoch
	s.mu.Unlock()
}

func (s *Server) deleteEpoch(id string) {
	s.mu.Lock()
	delete(s.epochs, id)
	s.mu.Unlock()
}

// LocalSandboxes returns a snapshot of locally managed sandboxes.
func (s *Server) LocalSandboxes() map[string]LocalSandbox {
	s.mgr.mu.Lock()
	list := make([]*nativeSandbox, 0, len(s.mgr.sandboxes))
	for _, sb := range s.mgr.sandboxes {
		list = append(list, sb)
	}
	s.mgr.mu.Unlock()
	out := make(map[string]LocalSandbox, len(list))
	for _, sb := range list {
		sb.mu.Lock()
		state := "running"
		if sb.destroyed {
			state = "stopped"
		} else if sb.dead {
			state = "failed"
		}
		id := sb.id
		tmpl := ""
		if sb.tmpl != nil {
			tmpl = sb.tmpl.Name
		}
		sb.mu.Unlock()
		out[id] = LocalSandbox{ID: id, Epoch: s.epochFor(id), State: state, Template: tmpl}
	}
	return out
}

// errEpochMismatch is returned when a create for an existing sandbox carries
// a different epoch than the one already recorded.
var errEpochMismatch = errors.New("epoch mismatch")

// createLocalOnce singleflights local sandbox creation per sandbox id so a
// concurrent HTTP create and reconcile recreate cannot race on the same
// sandbox directory/disk image.
func (s *Server) createLocalOnce(ctx context.Context, id string, epoch int64, spec runtime.Spec, snapshotDigest string) error {
	s.mu.Lock()
	if op := s.creates[id]; op != nil {
		done := op.done
		s.mu.Unlock()
		select {
		case <-done:
			return op.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if sb := s.lookupSandbox(id); sb != nil {
		cur := s.epochs[id]
		s.mu.Unlock()
		if cur == epoch {
			return nil
		}
		return errEpochMismatch
	}
	op := &createOp{done: make(chan struct{})}
	s.creates[id] = op
	// Publish the epoch before mgr.Create inserts the sandbox into its local
	// map: heartbeats/reconcile can observe the sandbox as soon as prepare
	// starts and must see the matching epoch or they will fence/destroy it
	// mid-create.
	s.epochs[id] = epoch
	s.mu.Unlock()

	spec.ID = id
	var err error
	if snapshotDigest != "" {
		_, err = s.mgr.CreateFromSnapshot(ctx, spec, snapshotDigest)
	} else {
		_, err = s.mgr.Create(ctx, spec)
	}

	s.mu.Lock()
	op.err = err
	if err != nil {
		if s.epochs[id] == epoch {
			delete(s.epochs, id)
		}
	}
	delete(s.creates, id)
	close(op.done)
	s.mu.Unlock()
	return err
}

// CreateLocal creates a sandbox on behalf of the reconcile loop.
func (s *Server) CreateLocal(ctx context.Context, id string, epoch int64, spec runtime.Spec, snapshotDigest string) error {
	return s.createLocalOnce(ctx, id, epoch, spec, snapshotDigest)
}

// DestroyLocal destroys a sandbox (idempotent).
func (s *Server) DestroyLocal(ctx context.Context, id string) error {
	sb := s.lookupSandbox(id)
	s.deleteEpoch(id)
	if sb == nil {
		return nil
	}
	return sb.Destroy(ctx)
}

type workerErrorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	reqID := r.Header.Get("X-Request-Id")
	w.Header().Set("X-Request-Id", reqID)
	writeJSON(w, status, workerErrorBody{Code: code, Message: msg, RequestID: reqID})
}

type reqIDKey struct{}

func requestIDFrom(r *http.Request) string {
	if v, ok := r.Context().Value(reqIDKey{}).(string); ok {
		return v
	}
	return ""
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/sandboxes", s.handleInternalCreate)
	mux.HandleFunc("DELETE /internal/sandboxes/{id}", s.handleInternalDelete)
	mux.HandleFunc("POST /internal/sandboxes/{id}/snapshot", s.handleInternalSnapshot)
	mux.HandleFunc("HEAD /internal/snapshot-layers/{digest}", s.handleLayerHead)
	mux.HandleFunc("PUT /internal/snapshot-layers/{digest}", s.handleLayerPut)
	mux.HandleFunc("DELETE /internal/snapshot-layers/{digest}", s.handleLayerDelete)
	mux.HandleFunc("GET /internal/status", s.handleInternalStatus)
	mux.HandleFunc("GET /v1/sandboxes/{id}/exec", s.handleWSExec)
	mux.HandleFunc("PUT /v1/sandboxes/{id}/files", s.handleFilePut)
	mux.HandleFunc("GET /v1/sandboxes/{id}/files", s.handleFileGet)
	mux.HandleFunc("GET /v1/sandboxes/{id}/recordings", s.handleRecordingsList)
	mux.HandleFunc("GET /v1/sandboxes/{id}/recordings/{execID}", s.handleRecordingGet)
	mux.HandleFunc("POST /internal/sandboxes/{id}/ports", s.handleInternalPortOpen)
	mux.HandleFunc("DELETE /internal/sandboxes/{id}/ports/{hostPort}", s.handleInternalPortClose)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "worker_id": s.cfg.ID})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.writeError(w, r, http.StatusNotFound, "not_found", "route not found")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get("X-Request-Id")
		if reqID == "" {
			var b [8]byte
			_, _ = rand.Read(b[:])
			reqID = "req_" + hex.EncodeToString(b[:])
		}
		w.Header().Set("X-Request-Id", reqID)
		ctx := context.WithValue(r.Context(), reqIDKey{}, reqID)
		ctx, span := obs.WithTraceparent(ctx, r.Header.Get(execsvc.HeaderTraceparent), r.Method+" "+r.URL.Path)
		r = r.WithContext(ctx)
		defer span.End()
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	s.metrics.Handler(func(reg *obs.Registry) {
		for _, st := range s.mgr.WarmStats() {
			reg.Set("airlock_warm_pool_ready", "Warm containers ready", obs.Labels{"template": st.Template}, float64(st.Ready))
		}
		counts := map[[2]string]int{}
		for _, ls := range s.LocalSandboxes() {
			if ls.State == "running" {
				counts[[2]string{ls.Template, string(runtime.TierNative)}]++
			}
		}
		for k, n := range counts {
			reg.Set("airlock_sandboxes_active", "Active sandboxes on this worker", obs.Labels{"template": k[0], "tier": k[1]}, float64(n))
		}
	}).ServeHTTP(w, r)
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if h == "" {
		return ""
	}
	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

// requireInternal verifies a CP-signed internal token (type=internal).
func (s *Server) requireInternal(w http.ResponseWriter, r *http.Request) bool {
	v := s.getVerifier()
	if v == nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "verifier_unavailable", "worker has not received the CP public key yet")
		return false
	}
	tok := bearerToken(r)
	if tok == "" {
		s.writeError(w, r, http.StatusUnauthorized, "unauthorized", "missing internal token")
		return false
	}
	claims, err := v.Verify(tok)
	if err != nil || claims.Type != token.TypeInternal || !claims.HasScope(token.ScopeInternal) {
		s.writeError(w, r, http.StatusUnauthorized, "unauthorized", "invalid or expired internal token")
		return false
	}
	return true
}

func (s *Server) handleInternalCreate(w http.ResponseWriter, r *http.Request) {
	if !s.requireInternal(w, r) {
		return
	}
	var req execsvc.WorkerCreateRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	if err := dec.Decode(&req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := validateSandboxID(req.SandboxID); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Epoch <= 0 {
		s.writeError(w, r, http.StatusBadRequest, "invalid_request", "epoch must be positive")
		return
	}
	spec := req.Spec
	spec.ID = req.SandboxID
	if spec.Tier == "" {
		spec.Tier = runtime.TierNative
	}
	if err := s.createLocalOnce(r.Context(), req.SandboxID, req.Epoch, spec, req.SnapshotDigest); err != nil {
		if errors.Is(err, errEpochMismatch) {
			s.writeError(w, r, http.StatusConflict, "epoch_mismatch", "sandbox already exists with another epoch")
			return
		}
		s.writeError(w, r, http.StatusInternalServerError, "create_failed", err.Error())
		return
	}
	s.metrics.Inc("airlock_sandbox_create_total", "Worker-side sandbox creates", obs.Labels{"template": spec.Template, "result": "success"})
	writeJSON(w, http.StatusOK, execsvc.WorkerCreateResponse{ID: req.SandboxID, State: "ready"})
}

func (s *Server) handleInternalDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireInternal(w, r) {
		return
	}
	id := r.PathValue("id")
	var epoch int64
	if es := r.URL.Query().Get("epoch"); es != "" {
		v, err := strconv.ParseInt(es, 10, 64)
		if err != nil || v <= 0 {
			s.writeError(w, r, http.StatusBadRequest, "invalid_request", "invalid epoch")
			return
		}
		epoch = v
	}
	sb := s.lookupSandbox(id)
	if sb == nil {
		s.deleteEpoch(id)
		s.writeError(w, r, http.StatusNotFound, "not_found", "sandbox not found")
		return
	}
	if epoch > 0 {
		if cur := s.epochFor(id); cur != 0 && cur != epoch {
			s.writeError(w, r, http.StatusConflict, "epoch_mismatch", "epoch mismatch; ignoring stale delete")
			return
		}
	}
	if err := sb.Destroy(r.Context()); err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "destroy_failed", err.Error())
		return
	}
	s.ports.closeForSandbox(id)
	s.deleteEpoch(id)
	s.metrics.Inc("airlock_gc_actions_total", "GC actions", obs.Labels{"kind": "sandbox_destroyed"})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "state": "stopped"})
}

func (s *Server) handleInternalStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireInternal(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"worker_id": s.cfg.ID,
		"endpoint":  s.cfg.Endpoint,
		"sandboxes": s.LocalSandboxes(),
		"warm":      s.mgr.WarmStats(),
		"templates": s.mgr.TemplateNames(),
	})
}

func (s *Server) observeExec(template string, exit runtime.Exit, duration, firstByte time.Duration) {
	s.metrics.Inc("airlock_exec_total", "Execs by reason", obs.Labels{"template": template, "reason": string(exit.Reason)})
	s.metrics.Observe("airlock_exec_duration_seconds", "Exec duration", obs.Labels{"template": template}, duration.Seconds())
	if firstByte > 0 {
		s.metrics.Observe("airlock_exec_first_byte_seconds", "Time to first output byte", obs.Labels{"template": template}, firstByte.Seconds())
	}
	s.metrics.Add("airlock_exec_cpu_usec_total", "Exec CPU usec", obs.Labels{"template": template}, float64(exit.CPUUsec))
	if exit.PeakMemoryBytes > 0 {
		s.metrics.Set("airlock_sandbox_memory_peak_bytes", "Peak memory bytes of last exec", obs.Labels{"template": template}, float64(exit.PeakMemoryBytes))
	}
}

var errNotAuthorized = errors.New("worker: unauthorized")
