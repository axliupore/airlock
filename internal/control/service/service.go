// Package service implements control-plane business operations: sandbox
// lifecycle, quota admission, leases, worker RPC and token issuance.
package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	controlegress "github.com/axliupore/airlock/internal/control/egress"
	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/internal/control/token"
	"github.com/axliupore/airlock/internal/guard"
	"github.com/axliupore/airlock/internal/obs"
	"github.com/axliupore/airlock/internal/store/blob"
)

// APIError is an error with a stable machine code and HTTP status.
type APIError struct {
	Status     int            `json:"-"`
	Code       string         `json:"code"`
	Message    string         `json:"message"`
	RetryAfter int            `json:"-"`
	Details    map[string]any `json:"details,omitempty"`
}

func (e *APIError) Error() string { return e.Code + ": " + e.Message }

// AsAPIError extracts an APIError or wraps err as internal_error.
func AsAPIError(err error) *APIError {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae
	}
	return &APIError{Status: http.StatusInternalServerError, Code: "internal_error", Message: err.Error()}
}

func errBadRequest(code, msg string) *APIError {
	return &APIError{Status: http.StatusBadRequest, Code: code, Message: msg}
}
func errNotFound(code, msg string) *APIError {
	return &APIError{Status: http.StatusNotFound, Code: code, Message: msg}
}
func errConflict(code, msg string) *APIError {
	return &APIError{Status: http.StatusConflict, Code: code, Message: msg}
}
func errForbidden(code, msg string) *APIError {
	return &APIError{Status: http.StatusForbidden, Code: code, Message: msg}
}

// Config holds control-plane timing knobs.
type Config struct {
	SandboxTokenTTL           time.Duration
	InternalTokenTTL          time.Duration
	LeaseTTL                  time.Duration
	OfflineAfter              time.Duration
	CreatingTimeout           time.Duration
	StoppingTimeout           time.Duration
	ReservationTTL            time.Duration
	IdempotencyPendingTimeout time.Duration
	IdempotencyTTL            time.Duration
	DefaultTTL                time.Duration
	WorkerCallTimeout         time.Duration
	WorkerSnapshotTimeout     time.Duration
	MaxForkCount              int
	SnapshotGCGrace           time.Duration
	MaxPortsPerSandbox        int
}

func (c Config) WithDefaults() Config {
	if c.SandboxTokenTTL == 0 {
		c.SandboxTokenTTL = 10 * time.Minute
	}
	if c.InternalTokenTTL == 0 {
		c.InternalTokenTTL = time.Hour
	}
	if c.LeaseTTL == 0 {
		c.LeaseTTL = 15 * time.Second
	}
	if c.OfflineAfter == 0 {
		c.OfflineAfter = 6 * time.Second
	}
	if c.CreatingTimeout == 0 {
		c.CreatingTimeout = 10 * time.Second
	}
	if c.StoppingTimeout == 0 {
		c.StoppingTimeout = 30 * time.Second
	}
	if c.ReservationTTL == 0 {
		c.ReservationTTL = 30 * time.Second
	}
	if c.IdempotencyPendingTimeout == 0 {
		c.IdempotencyPendingTimeout = 30 * time.Second
	}
	if c.IdempotencyTTL == 0 {
		c.IdempotencyTTL = 24 * time.Hour
	}
	if c.DefaultTTL == 0 {
		c.DefaultTTL = time.Hour
	}
	if c.WorkerCallTimeout == 0 {
		c.WorkerCallTimeout = 10 * time.Second
	}
	if c.WorkerSnapshotTimeout == 0 {
		c.WorkerSnapshotTimeout = 60 * time.Second
	}
	if c.MaxForkCount == 0 {
		c.MaxForkCount = 10
	}
	if c.MaxPortsPerSandbox == 0 {
		c.MaxPortsPerSandbox = 8
	}
	if c.SnapshotGCGrace == 0 {
		c.SnapshotGCGrace = 2 * time.Second
	}
	return c
}

// WorkerClient is the internal CP -> worker API client.
type WorkerClient interface {
	CreateSandbox(ctx context.Context, endpoint, internalToken string, req execsvc.WorkerCreateRequest) error
	DeleteSandbox(ctx context.Context, endpoint, internalToken, sandboxID string, epoch int64) error
	SnapshotSandbox(ctx context.Context, endpoint, internalToken, sandboxID string) (digest string, body io.ReadCloser, err error)
	HasSnapshotLayer(ctx context.Context, endpoint, internalToken, digest string) (bool, error)
	PutSnapshotLayer(ctx context.Context, endpoint, internalToken, digest string, r io.Reader) error
	DeleteSnapshotLayer(ctx context.Context, endpoint, internalToken, digest string) error
	OpenPort(ctx context.Context, endpoint, internalToken, sandboxID string, req execsvc.PortOpenRequest) (execsvc.PortOpenResponse, error)
	ClosePort(ctx context.Context, endpoint, internalToken, sandboxID string, hostPort int) error
}

// Service is the control-plane core.
type Service struct {
	Store        *store.Store
	Signer       *token.Signer
	WorkerClient WorkerClient
	Blob         blob.Store
	Metrics      *obs.Registry
	Guard        *guard.Engine
	Egress       *controlegress.Service
	Config       Config
	Now          func() time.Time

	forkMu   sync.Mutex
	forkSems map[string]chan struct{}
}

// New creates a Service with defaults.
func New(st *store.Store, signer *token.Signer, wc WorkerClient, metrics *obs.Registry, cfg Config) *Service {
	if metrics == nil {
		metrics = obs.NewRegistry()
	}
	return &Service{
		Store: st, Signer: signer, WorkerClient: wc, Metrics: metrics,
		Guard:    &guard.Engine{Metrics: metrics},
		Egress:   controlegress.NewService(st, metrics),
		Config:   cfg.WithDefaults(),
		Now:      func() time.Time { return time.Now().UTC() },
		forkSems: map[string]chan struct{}{},
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

// IssueSandboxToken signs a short-lived sandbox token.
func (s *Service) IssueSandboxToken(tenant, sandboxID string) (string, time.Time, error) {
	return s.IssueSandboxTokenFor(tenant, sandboxID, defaultSandboxSubject)
}

// IssueSandboxTokenFor signs a short-lived sandbox token carrying the
// requester identity (used as approvals.requested_by for four-eye checks).
func (s *Service) IssueSandboxTokenFor(tenant, sandboxID, subject string) (string, time.Time, error) {
	now := s.now()
	exp := now.Add(s.Config.SandboxTokenTTL)
	tok, err := s.Signer.Sign(token.Claims{
		Type: token.TypeSandbox, Tenant: tenant, SandboxID: sandboxID, Subject: subject,
		Scopes: []string{token.ScopeExec}, IssuedAt: now.Unix(), ExpiresAt: exp.Unix(),
	})
	return tok, exp, err
}

// IssueInternalToken signs a short-lived CP->worker internal token.
func (s *Service) IssueInternalToken(workerID string) (string, time.Time, error) {
	now := s.now()
	exp := now.Add(s.Config.InternalTokenTTL)
	tok, err := s.Signer.Sign(token.Claims{
		Type: token.TypeInternal, WorkerID: workerID, Scopes: []string{token.ScopeInternal},
		IssuedAt: now.Unix(), ExpiresAt: exp.Unix(),
	})
	return tok, exp, err
}

// IssueWorkerToken signs a short-lived worker->CP agent token.
func (s *Service) IssueWorkerToken(workerID string) (string, time.Time, error) {
	now := s.now()
	exp := now.Add(s.Config.InternalTokenTTL)
	tok, err := s.Signer.Sign(token.Claims{
		Type: token.TypeWorker, WorkerID: workerID, Scopes: []string{token.ScopeWorker},
		IssuedAt: now.Unix(), ExpiresAt: exp.Unix(),
	})
	return tok, exp, err
}

// PublicKeyBase64 returns the CP verifying key for worker registration.
func (s *Service) PublicKeyBase64() string { return token.PublicKeyBase64(s.Signer.PublicKey()) }

// defaultSandboxSubject is used for sandbox tokens issued without an explicit
// requester principal (e.g. service-internal helpers). The worker requires a
// non-empty Subject so four-eyes approval checks are meaningful.
const defaultSandboxSubject = "system:service"

// cleanupCtx returns a context for compensation/rollback work that must still
// run after the client's request context is cancelled (e.g. the connection
// dropped after the worker RPC started). It cancels independently but keeps
// trace values from the parent.
func cleanupCtx(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), 15*time.Second)
}

func (s *Service) execURL(endpoint, sandboxID string) string {
	return strings.TrimRight(endpoint, "/") + "/v1/sandboxes/" + sandboxID + "/exec"
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func randomID(prefix string, nBytes int) string { return prefix + randomHex(nBytes) }

func obsLabels(kv ...string) map[string]string {
	m := make(map[string]string, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}
