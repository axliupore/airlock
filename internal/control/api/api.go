// Package api implements the HTTP control-plane API (public /v1 and internal
// /internal routes).
package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/axliupore/airlock/internal/control/auth"
	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/service"
	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/internal/control/token"
	"github.com/axliupore/airlock/internal/obs"
)

// Config configures the CP HTTP server.
type Config struct {
	WorkerBootstrapToken string
	Logger               *slog.Logger
	// MetricsPublic exposes GET /metrics without authentication. It is off by
	// default: metrics reveal worker IDs, templates and sandbox counts and the
	// handler runs several database queries per scrape.
	MetricsPublic bool
}

// Server is the control-plane HTTP handler.
type Server struct {
	Service              *service.Service
	Auth                 *auth.Authenticator
	Registry             *obs.Registry
	WorkerBootstrapToken string
	Logger               *slog.Logger
	MetricsPublic        bool
}

// NewServer builds a Server.
func NewServer(svc *service.Service, cfg Config) *Server {
	reg := svc.Metrics
	if reg == nil {
		reg = obs.NewRegistry()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	return &Server{
		Service: svc, Auth: &auth.Authenticator{Store: svc.Store}, Registry: reg,
		WorkerBootstrapToken: cfg.WorkerBootstrapToken, Logger: logger, MetricsPublic: cfg.MetricsPublic,
	}
}

type ctxKey int

const (
	ctxRequestID ctxKey = iota + 1
)

func requestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxRequestID).(string); ok {
		return v
	}
	return ""
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get("X-Request-Id")
		if reqID == "" {
			reqID = newRequestID()
		}
		w.Header().Set("X-Request-Id", reqID)
		ctx := context.WithValue(r.Context(), ctxRequestID, reqID)
		ctx, span := obs.WithTraceparent(ctx, r.Header.Get("traceparent"), r.Method+" "+r.URL.Path)
		span.SetAttr("http.method", r.Method)
		span.SetAttr("http.path", r.URL.Path)
		sw := &statusWriter{ResponseWriter: w}
		start := time.Now()
		defer func() {
			span.SetAttr("http.status", sw.status)
			span.End()
			obs.LogSpan(s.Logger, span)
			status := sw.status
			if status == 0 {
				status = http.StatusOK
			}
			s.Logger.Info("http_request",
				"request_id", reqID, "trace_id", span.TraceID, "span_id", span.SpanID,
				"method", r.Method, "path", r.URL.Path, "status", status,
				"duration_ms", float64(time.Since(start).Microseconds())/1000.0)
		}()
		next.ServeHTTP(sw, r.WithContext(ctx))
	})
}

// Handler returns the HTTP handler with all routes registered.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /v1/templates", s.handleListTemplates)
	mux.HandleFunc("POST /v1/sandboxes", s.handleCreateSandbox)
	mux.HandleFunc("GET /v1/sandboxes", s.handleListSandboxes)
	mux.HandleFunc("GET /v1/sandboxes/{id}", s.handleGetSandbox)
	mux.HandleFunc("DELETE /v1/sandboxes/{id}", s.handleDeleteSandbox)
	mux.HandleFunc("POST /v1/sandboxes/{id}/snapshot", s.handleCreateSnapshot)
	mux.HandleFunc("GET /v1/snapshots", s.handleListSnapshots)
	mux.HandleFunc("DELETE /v1/snapshots/{id}", s.handleDeleteSnapshot)
	mux.HandleFunc("POST /v1/snapshots/{id}/fork", s.handleForkSnapshot)
	mux.HandleFunc("POST /v1/sandboxes/{id}/token", s.handleIssueToken)
	mux.HandleFunc("GET /v1/policies", s.handleGetPolicy)
	mux.HandleFunc("PUT /v1/policies", s.handlePutPolicy)
	mux.HandleFunc("GET /v1/approvals", s.handleListApprovals)
	mux.HandleFunc("POST /v1/approvals/{id}/decide", s.handleDecideApproval)
	mux.HandleFunc("GET /v1/audit", s.handleListAudit)
	mux.HandleFunc("GET /v1/decisions", s.handleListDecisions)
	mux.HandleFunc("PUT /v1/sandboxes/{id}/files", s.handlePutFile)
	mux.HandleFunc("GET /v1/sandboxes/{id}/files", s.handleGetFile)
	mux.HandleFunc("GET /v1/sandboxes/{id}/recordings", s.handleListRecordings)
	mux.HandleFunc("GET /v1/sandboxes/{id}/recordings/{execID}", s.handleGetRecording)
	mux.HandleFunc("POST /v1/sandboxes/{id}/ports", s.handleOpenPort)
	mux.HandleFunc("GET /v1/sandboxes/{id}/ports", s.handleListPorts)
	mux.HandleFunc("DELETE /v1/sandboxes/{id}/ports/{hostPort}", s.handleClosePort)

	// Internal APIs (never expose publicly; separate route space).
	mux.HandleFunc("POST /internal/workers/register", s.handleWorkerRegister)
	mux.HandleFunc("POST /internal/workers/{id}/heartbeat", s.handleWorkerHeartbeat)
	mux.HandleFunc("POST /internal/workers/{id}/reconcile", s.handleWorkerReconcile)
	mux.HandleFunc("POST /internal/review", s.handleReview)
	mux.HandleFunc("POST /internal/execs", s.handleRecordExec)
	mux.HandleFunc("POST /internal/egress/resolve", s.handleEgressResolve)
	mux.HandleFunc("POST /internal/egress/events", s.handleEgressEvent)

	// JSON 404 for unmatched routes.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if s.writeError(w, r, &service.APIError{Status: http.StatusNotFound, Code: "not_found", Message: "route not found"}) {
			return
		}
	})
	return s.middleware(mux)
}

type errorBody struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	RequestID string         `json:"request_id"`
	Details   map[string]any `json:"details,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) bool {
	ae := service.AsAPIError(err)
	if ae.Status == 0 {
		ae.Status = http.StatusInternalServerError
	}
	if ae.Status >= http.StatusInternalServerError {
		// Never leak raw database/worker/internal error strings to clients.
		s.Logger.Error("request_failed",
			"request_id", requestIDFromContext(r.Context()), "code", ae.Code, "error", err.Error())
		ae.Message = "internal server error"
		ae.Details = nil
	}
	if ae.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(ae.RetryAfter))
	}
	writeJSON(w, ae.Status, errorBody{Code: ae.Code, Message: ae.Message, RequestID: requestIDFromContext(r.Context()), Details: ae.Details})
	return true
}

func (s *Server) requirePrincipal(w http.ResponseWriter, r *http.Request, scope string) (store.Principal, bool) {
	p, err := s.Auth.AuthenticateRequest(r.Context(), r)
	if err != nil {
		if errors.Is(err, auth.ErrUnauthorized) {
			s.writeError(w, r, &service.APIError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "invalid or missing API key"})
		} else {
			s.writeError(w, r, err)
		}
		return store.Principal{}, false
	}
	if scope != "" && !auth.HasScope(p, scope) {
		s.writeError(w, r, &service.APIError{Status: http.StatusForbidden, Code: "insufficient_scope", Message: "API key lacks scope " + scope})
		return store.Principal{}, false
	}
	return p, true
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, v any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(ct, "application/json") {
		return &service.APIError{Status: http.StatusUnsupportedMediaType, Code: "invalid_content_type", Message: "Content-Type must be application/json"}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > maxBytes {
		return &service.APIError{Status: http.StatusRequestEntityTooLarge, Code: "request_too_large", Message: "request body too large"}
	}
	if len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		return &service.APIError{Status: http.StatusBadRequest, Code: "invalid_json", Message: err.Error()}
	}
	return nil
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "request_id": requestIDFromContext(r.Context())})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.MetricsPublic {
		if _, ok := s.requirePrincipal(w, r, auth.ScopeAdmin); !ok {
			return
		}
	}
	updater := func(reg *obs.Registry) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if counts, err := s.Service.Store.ActiveSandboxCounts(ctx); err == nil {
			for key, n := range counts {
				reg.Set("airlock_sandboxes_active", "Active sandboxes", obs.Labels{"template": key[0], "tier": key[1]}, float64(n))
			}
		}
		if ages, err := s.Service.Store.WorkerHeartbeatAges(ctx); err == nil {
			for id, age := range ages {
				reg.Set("airlock_worker_heartbeat_age_seconds", "Seconds since worker last heartbeat", obs.Labels{"worker": id}, age)
			}
		}
		if workers, err := s.Service.Store.ListWorkers(ctx); err == nil {
			warmTotals := map[string]int{}
			for _, wk := range workers {
				var warm map[string]int
				if json.Unmarshal(wk.Warm, &warm) == nil {
					for tpl, n := range warm {
						warmTotals[tpl] += n
					}
				}
			}
			for tpl, n := range warmTotals {
				reg.Set("airlock_warm_pool_ready", "Warm containers ready", obs.Labels{"template": tpl}, float64(n))
			}
		}
	}
	s.Registry.Handler(updater).ServeHTTP(w, r)
}

func (s *Server) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW); !ok {
		return
	}
	templates, err := s.Service.Store.ListTemplates(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if templates == nil {
		templates = []store.Template{}
	}
	writeJSON(w, http.StatusOK, templates)
}

func (s *Server) handleCreateSandbox(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	var req service.CreateSandboxRequest
	if err := decodeJSONBody(w, r, &req, 1<<20); err != nil {
		s.writeError(w, r, err)
		return
	}
	res, err := s.Service.CreateSandbox(r.Context(), p, r.Header.Get("Idempotency-Key"), req)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(res.Status)
	_, _ = w.Write(res.Raw)
}

func (s *Server) handleGetSandbox(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	d, err := s.Service.GetSandbox(r.Context(), p.TenantID, r.PathValue("id"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleListSandboxes(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit := 0
	if ls := q.Get("limit"); ls != "" {
		v, err := strconv.Atoi(ls)
		if err != nil || v < 1 {
			s.writeError(w, r, &service.APIError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "limit must be a positive integer"})
			return
		}
		limit = v
	}
	resp, err := s.Service.ListSandboxes(r.Context(), p.TenantID, q.Get("state"), q.Get("template"), q.Get("cursor"), limit)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteSandbox(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	force := false
	switch strings.ToLower(r.URL.Query().Get("force")) {
	case "true", "1", "yes":
		force = true
	}
	resp, err := s.Service.DeleteSandbox(r.Context(), p, r.PathValue("id"), force)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleIssueToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	resp, err := s.Service.IssueTokenFor(r.Context(), p, r.PathValue("id"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) queryLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	ls := r.URL.Query().Get("limit")
	if ls == "" {
		return 0, true
	}
	v, err := strconv.Atoi(ls)
	if err != nil || v < 1 {
		s.writeError(w, r, &service.APIError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "limit must be a positive integer"})
		return 0, false
	}
	return v, true
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	doc, digest, err := s.Service.GetPolicy(r.Context(), p.TenantID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": doc, "digest": digest, "tenant_id": p.TenantID})
}

func (s *Server) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	// Tenant policy controls guardrail/approval/egress behavior: writing it is
	// an administrative action and must not be possible with a routine
	// sandbox:rw key.
	p, ok := s.requirePrincipal(w, r, auth.ScopePolicyWrite)
	if !ok {
		return
	}
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(ct, "application/json") && !strings.HasPrefix(ct, "application/yaml") && !strings.HasPrefix(ct, "text/yaml") && !strings.HasPrefix(ct, "text/plain") {
		s.writeError(w, r, &service.APIError{Status: http.StatusUnsupportedMediaType, Code: "invalid_content_type", Message: "Content-Type must be application/json or application/yaml"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if len(raw) > 1<<20 {
		s.writeError(w, r, &service.APIError{Status: http.StatusRequestEntityTooLarge, Code: "request_too_large", Message: "request body too large"})
		return
	}
	global := false
	switch strings.ToLower(r.URL.Query().Get("global")) {
	case "true", "1", "yes":
		global = true
	}
	doc, digest, err := s.Service.PutPolicy(r.Context(), p, global, raw)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": doc, "digest": digest, "global": global})
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeApprovalWrite)
	if !ok {
		return
	}
	limit, ok := s.queryLimit(w, r)
	if !ok {
		return
	}
	list, err := s.Service.ListApprovals(r.Context(), p.TenantID, r.URL.Query().Get("status"), limit)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
}

type decideApprovalRequest struct {
	Approve *bool  `json:"approve"`
	Note    string `json:"note"`
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeApprovalWrite)
	if !ok {
		return
	}
	var req decideApprovalRequest
	if err := decodeJSONBody(w, r, &req, 64<<10); err != nil {
		s.writeError(w, r, err)
		return
	}
	if req.Approve == nil {
		s.writeError(w, r, &service.APIError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "approve (true/false) is required"})
		return
	}
	a, err := s.Service.DecideApproval(r.Context(), p, r.PathValue("id"), *req.Approve, req.Note)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeAuditRead)
	if !ok {
		return
	}
	limit, ok := s.queryLimit(w, r)
	if !ok {
		return
	}
	var sinceID int64
	if v := r.URL.Query().Get("since_id"); v != "" {
		parsed, err := strconv.ParseInt(v, 10, 64)
		if err != nil || parsed < 0 {
			s.writeError(w, r, &service.APIError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "since_id must be a non-negative integer"})
			return
		}
		sinceID = parsed
	}
	events, err := s.Service.ListAudit(r.Context(), p.TenantID, r.URL.Query().Get("sandbox_id"), r.URL.Query().Get("kind"), sinceID, limit)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	next := sinceID
	if len(events) > 0 {
		next = events[len(events)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "next_since_id": next})
}

func (s *Server) handleListDecisions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeAuditRead)
	if !ok {
		return
	}
	limit, ok := s.queryLimit(w, r)
	if !ok {
		return
	}
	decisions, err := s.Service.ListDecisions(r.Context(), p.TenantID, r.URL.Query().Get("sandbox_id"), limit)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"decisions": decisions})
}

func (s *Server) handleCreateSnapshot(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSONBody(w, r, &req, 64<<10); err != nil {
		s.writeError(w, r, err)
		return
	}
	snap, err := s.Service.CreateSnapshot(r.Context(), p, r.PathValue("id"), req.Name)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"snapshot_id": snap.ID, "snapshot": snap})
}

func (s *Server) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	includeDeleted := false
	switch strings.ToLower(r.URL.Query().Get("include_deleted")) {
	case "1", "true", "yes":
		includeDeleted = true
	}
	if r.URL.Query().Get("state") == "deleted" {
		includeDeleted = true
	}
	snaps, err := s.Service.ListSnapshots(r.Context(), p.TenantID, includeDeleted)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if r.URL.Query().Get("state") == "deleted" {
		filtered := snaps[:0]
		for _, sn := range snaps {
			if sn.State == "deleted" {
				filtered = append(filtered, sn)
			}
		}
		snaps = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps})
}

func (s *Server) handleDeleteSnapshot(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	force := false
	switch strings.ToLower(r.URL.Query().Get("force")) {
	case "true", "1", "yes":
		force = true
	}
	snap, err := s.Service.DeleteSnapshot(r.Context(), p, r.PathValue("id"), force)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleForkSnapshot(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	var req struct {
		Count int `json:"count"`
	}
	if err := decodeJSONBody(w, r, &req, 64<<10); err != nil {
		s.writeError(w, r, err)
		return
	}
	if req.Count == 0 {
		req.Count = 1
	}
	sandboxes, err := s.Service.ForkSnapshot(r.Context(), p, r.PathValue("id"), req.Count)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, sandboxes)
}

var fileProxyClient = &http.Client{
	Timeout: 120 * time.Second,
	// A worker redirect must never turn the CP into an open proxy/SSRF pivot.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// proxySandboxWorker relays an authenticated sandbox-scoped request to the
// owning worker under the /v1/sandboxes/{id} prefix. rawBody forwards the
// client body (file PUT); otherwise the request is a GET.
func (s *Server) proxySandboxWorker(w http.ResponseWriter, r *http.Request, suffix string, rawBody bool) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	id := r.PathValue("id")
	endpoint, tok, err := s.Service.FileProxyTarget(r.Context(), p, id)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	target := endpoint + "/v1/sandboxes/" + url.PathEscape(id) + suffix
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	var body io.Reader
	if rawBody {
		body = r.Body
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	for _, h := range []string{"Content-Type", "X-File-Mode"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if rid := requestIDFromContext(r.Context()); rid != "" {
		req.Header.Set("X-Request-Id", rid)
	}
	if tp := r.Header.Get("traceparent"); tp != "" {
		req.Header.Set("traceparent", tp)
	}
	resp, err := fileProxyClient.Do(req)
	if err != nil {
		s.writeError(w, r, &service.APIError{Status: http.StatusBadGateway, Code: "worker_unavailable", Message: "worker unavailable"})
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Content-Length", "X-Request-Id"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.Header().Set("X-Request-Id", requestIDFromContext(r.Context()))
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) handlePutFile(w http.ResponseWriter, r *http.Request) {
	s.proxySandboxWorker(w, r, "/files", true)
}
func (s *Server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	s.proxySandboxWorker(w, r, "/files", false)
}

func (s *Server) handleListRecordings(w http.ResponseWriter, r *http.Request) {
	s.proxySandboxWorker(w, r, "/recordings", false)
}

func (s *Server) handleGetRecording(w http.ResponseWriter, r *http.Request) {
	execID := r.PathValue("execID")
	s.proxySandboxWorker(w, r, "/recordings/"+url.PathEscape(execID), false)
}

func (s *Server) handleOpenPort(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	var req struct {
		Port int `json:"port"`
	}
	if err := decodeJSONBody(w, r, &req, 64<<10); err != nil {
		s.writeError(w, r, err)
		return
	}
	m, err := s.Service.OpenSandboxPort(r.Context(), p, r.PathValue("id"), req.Port)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, m)
}

func (s *Server) handleListPorts(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	ports, err := s.Service.ListSandboxPorts(r.Context(), p, r.PathValue("id"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ports": ports})
}

func (s *Server) handleClosePort(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requirePrincipal(w, r, auth.ScopeSandboxRW)
	if !ok {
		return
	}
	hostPort, err := strconv.Atoi(r.PathValue("hostPort"))
	if err != nil || hostPort < 1 || hostPort > 65535 {
		s.writeError(w, r, &service.APIError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "invalid host port"})
		return
	}
	m, err := s.Service.CloseSandboxPort(r.Context(), p, r.PathValue("id"), hostPort)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

// --- internal endpoints ---

func (s *Server) handleWorkerRegister(w http.ResponseWriter, r *http.Request) {
	tok := auth.Bearer(r)
	if s.WorkerBootstrapToken == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.WorkerBootstrapToken)) != 1 {
		s.writeError(w, r, &service.APIError{Status: http.StatusUnauthorized, Code: "invalid_worker_token", Message: "invalid bootstrap worker token"})
		return
	}
	var req execsvc.RegisterRequest
	if err := decodeJSONBody(w, r, &req, 1<<20); err != nil {
		s.writeError(w, r, err)
		return
	}
	resp, err := s.Service.RegisterWorker(r.Context(), req)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) verifyWorkerToken(w http.ResponseWriter, r *http.Request, pathWorkerID string) (token.Claims, bool) {
	raw := auth.Bearer(r)
	if raw == "" {
		s.writeError(w, r, &service.APIError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "missing worker token"})
		return token.Claims{}, false
	}
	claims, err := s.Service.Signer.Verifier().Verify(raw)
	if err != nil || claims.Type != token.TypeWorker || !claims.HasScope(token.ScopeWorker) {
		s.writeError(w, r, &service.APIError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "invalid or expired worker token"})
		return token.Claims{}, false
	}
	if pathWorkerID != "" && claims.WorkerID != pathWorkerID {
		s.writeError(w, r, &service.APIError{Status: http.StatusForbidden, Code: "forbidden", Message: "token does not belong to this worker"})
		return token.Claims{}, false
	}
	return claims, true
}

func (s *Server) handleWorkerHeartbeat(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("id")
	if _, ok := s.verifyWorkerToken(w, r, workerID); !ok {
		return
	}
	var req execsvc.HeartbeatRequest
	if err := decodeJSONBody(w, r, &req, 2<<20); err != nil {
		s.writeError(w, r, err)
		return
	}
	resp, err := s.Service.Heartbeat(r.Context(), workerID, req)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWorkerReconcile(w http.ResponseWriter, r *http.Request) {
	workerID := r.PathValue("id")
	if _, ok := s.verifyWorkerToken(w, r, workerID); !ok {
		return
	}
	var req execsvc.ReconcileRequest
	if err := decodeJSONBody(w, r, &req, 4<<20); err != nil {
		s.writeError(w, r, err)
		return
	}
	resp, err := s.Service.ReconcileWorker(r.Context(), workerID, req)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleReview(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.verifyWorkerToken(w, r, "")
	if !ok {
		return
	}
	var req execsvc.ReviewRequest
	if err := decodeJSONBody(w, r, &req, 1<<20); err != nil {
		s.writeError(w, r, err)
		return
	}
	resp, err := s.Service.ReviewExec(r.Context(), claims.WorkerID, req)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRecordExec(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.verifyWorkerToken(w, r, "")
	if !ok {
		return
	}
	var rec execsvc.ExecRecord
	if err := decodeJSONBody(w, r, &rec, 1<<20); err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.Service.RecordExec(r.Context(), claims.WorkerID, rec); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "request_id": requestIDFromContext(r.Context())})
}

func (s *Server) handleEgressResolve(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.verifyWorkerToken(w, r, "")
	if !ok {
		return
	}
	var req execsvc.EgressResolveRequest
	if err := decodeJSONBody(w, r, &req, 1<<20); err != nil {
		s.writeError(w, r, err)
		return
	}
	pol, err := s.Service.ResolveEgressPolicy(r.Context(), claims.WorkerID, req.SandboxID)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, execsvc.EgressResolveResponse{Policy: pol})
}

func (s *Server) handleEgressEvent(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.verifyWorkerToken(w, r, "")
	if !ok {
		return
	}
	var req execsvc.EgressEventRequest
	if err := decodeJSONBody(w, r, &req, 1<<20); err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.Service.RecordEgressEvent(r.Context(), claims.WorkerID, req.Event); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "request_id": requestIDFromContext(r.Context())})
}
