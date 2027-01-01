// Package execsvc defines wire types shared between the control plane and the
// worker for exec/WS, worker agent RPCs and review/report callbacks.
package execsvc

import (
	"encoding/json"
	"time"

	pegress "github.com/axliupore/airlock/internal/egress"
	"github.com/axliupore/airlock/pkg/runtime"
)

// Header names used by internal APIs.
const (
	HeaderRequestID   = "X-Request-Id"
	HeaderBootstrap   = "X-Worker-Bootstrap"
	HeaderTraceparent = "traceparent"
)

// WorkerCreateRequest is POST /internal/sandboxes (CP -> worker).
type WorkerCreateRequest struct {
	SandboxID      string       `json:"sandbox_id"`
	Epoch          int64        `json:"epoch"`
	Spec           runtime.Spec `json:"spec"`
	SnapshotDigest string       `json:"snapshot_digest,omitempty"`
}

// WorkerCreateResponse is returned by POST /internal/sandboxes.
type WorkerCreateResponse struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// ReconcileActual is one local sandbox in a reconcile report.
type ReconcileActual struct {
	Epoch int64  `json:"epoch"`
	State string `json:"state"`
}

// ReconcileFailure reports a failed create for a desired creating sandbox.
type ReconcileFailure struct {
	SandboxID string `json:"sandbox_id"`
	Epoch     int64  `json:"epoch"`
	Error     string `json:"error"`
}

// ReconcileRequest is POST /internal/workers/{id}/reconcile (worker -> CP).
type ReconcileRequest struct {
	Sandboxes    map[string]ReconcileActual `json:"sandboxes,omitempty"`
	Failed       []ReconcileFailure         `json:"failed,omitempty"`
	CachedLayers []string                   `json:"cached_layers,omitempty"`
}

// ReconcileCreate asks the worker to (re)create a creating sandbox.
type ReconcileCreate struct {
	SandboxID      string       `json:"sandbox_id"`
	Epoch          int64        `json:"epoch"`
	Spec           runtime.Spec `json:"spec"`
	SnapshotDigest string       `json:"snapshot_digest,omitempty"`
}

// ReconcileResponse is CP's desired state to the worker.
type ReconcileResponse struct {
	Desired      map[string]int64  `json:"desired"`                 // sandbox_id -> epoch
	Delete       []string          `json:"delete,omitempty"`        // local ids to destroy
	Create       []ReconcileCreate `json:"create,omitempty"`        // missing creating ids to rebuild
	DeleteLayers []string          `json:"delete_layers,omitempty"` // snapshot layer cache digests to purge
}

// Snapshot headers used by internal worker snapshot streaming.
const (
	HeaderSnapshotDigest = "X-Airlock-Snapshot-Digest"
	HeaderSnapshotSize   = "X-Airlock-Snapshot-Size"
)

// HeartbeatRequest is POST /internal/workers/{id}/heartbeat.
type HeartbeatRequest struct {
	Usage               json.RawMessage  `json:"usage,omitempty"`
	Warm                map[string]int   `json:"warm,omitempty"`
	SandboxIDsWithEpoch map[string]int64 `json:"sandbox_ids_with_epoch,omitempty"`
}

// HeartbeatResponse is returned by heartbeat.
type HeartbeatResponse struct {
	RenewedSandboxIDs []string `json:"renewed_sandbox_ids"`
}

// RegisterRequest is POST /internal/workers/register.
type RegisterRequest struct {
	ID       string          `json:"id"`
	Endpoint string          `json:"endpoint"`
	Version  string          `json:"version"`
	Capacity json.RawMessage `json:"capacity"`
	// Secret is the per-worker enrollment secret returned once on first
	// registration. Required when re-registering an existing worker ID.
	Secret string `json:"enrollment_secret,omitempty"`
}

// RegisterResponse is returned by registration.
type RegisterResponse struct {
	WorkerID      string    `json:"worker_id"`
	InternalToken string    `json:"internal_token"`
	ExpiresAt     time.Time `json:"expires_at"`
	PublicKey     string    `json:"public_key"` // base64 Ed25519 verifying key
	// EnrollmentSecret is returned only on the worker's first registration.
	EnrollmentSecret string `json:"enrollment_secret,omitempty"`
}

// ReviewRequest is POST /internal/review (worker -> CP).
type ReviewRequest struct {
	TenantID              string            `json:"tenant_id"`
	SandboxID             string            `json:"sandbox_id"`
	ExecID                string            `json:"exec_id"`
	Cmd                   []string          `json:"cmd"`
	Cwd                   string            `json:"cwd,omitempty"`
	TTY                   bool              `json:"tty,omitempty"`
	Requester             string            `json:"requester,omitempty"`
	EnvDigest             string            `json:"env_digest,omitempty"`
	ReferencedFileDigests map[string]string `json:"referenced_file_digests,omitempty"`
	RecentCommands        []string          `json:"recent_commands,omitempty"`
}

// ReviewResponse is returned by review.
type ReviewResponse struct {
	Decision         string   `json:"decision"` // allow | deny | require_approval
	DecisionID       string   `json:"decision_id"`
	Reason           string   `json:"reason,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	Code             string   `json:"code,omitempty"`
	ApprovalRequired bool     `json:"approval_required,omitempty"`
	ApprovalID       string   `json:"approval_id,omitempty"`
}

// ExecRecord is POST /internal/execs (worker -> CP) after an exec ends.
type ExecRecord struct {
	ID         string       `json:"id"`
	SandboxID  string       `json:"sandbox_id"`
	TenantID   string       `json:"tenant_id"`
	CmdPreview string       `json:"cmd_preview"`
	CmdHash    string       `json:"cmd_hash,omitempty"`
	TTY        bool         `json:"tty"`
	DecisionID string       `json:"decision_id,omitempty"`
	StartedAt  time.Time    `json:"started_at"`
	EndedAt    time.Time    `json:"ended_at"`
	Exit       runtime.Exit `json:"exit"`
}

// WSClientFrame is the first frame and subsequent client frames of WS exec.
// The first frame carries cmd/cwd/env/tty/rows/cols/timeout_ms; subsequent
// frames carry type=stdin|resize|signal.
type WSClientFrame struct {
	Type      string            `json:"type,omitempty"`
	Cmd       []string          `json:"cmd,omitempty"`
	Cwd       string            `json:"cwd,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	TTY       bool              `json:"tty,omitempty"`
	Rows      uint16            `json:"rows,omitempty"`
	Cols      uint16            `json:"cols,omitempty"`
	TimeoutMS int64             `json:"timeout_ms,omitempty"`
	Data      string            `json:"data,omitempty"`
	Signal    string            `json:"signal,omitempty"`
}

// WSExecUsage maps init exec_exit usage fields to the WS exit contract.
type WSExecUsage struct {
	CPUUsec     int64 `json:"cpu_usec"`
	MaxrssBytes int64 `json:"maxrss_bytes"`
	OOMKilled   bool  `json:"oom_killed"`
	Truncated   bool  `json:"truncated"`
}

// WSServerFrame is sent by the worker WS exec handler. Exactly one of the
// type-specific fields is set according to Type.
type WSServerFrame struct {
	Type       string       `json:"type"` // stdout | stderr | exit | error
	Data       string       `json:"data,omitempty"`
	Reason     string       `json:"reason,omitempty"`
	ExitCode   int          `json:"exit_code,omitempty"`
	Signal     int          `json:"signal,omitempty"`
	Usage      *WSExecUsage `json:"usage,omitempty"`
	Code       string       `json:"code,omitempty"`
	Message    string       `json:"message,omitempty"`
	ApprovalID string       `json:"approval_id,omitempty"`
}

// WSExitFrame is the exact DESIGN 5.1 exit contract:
// {type:"exit", reason, exit_code, signal, usage:{cpu_usec,maxrss_bytes,oom_killed,truncated}}.
type WSExitFrame struct {
	Type     string      `json:"type"`
	Reason   string      `json:"reason"`
	ExitCode int         `json:"exit_code"`
	Signal   int         `json:"signal"`
	Usage    WSExecUsage `json:"usage"`
}

// EgressResolveRequest is POST /internal/egress/resolve (worker -> CP).
type EgressResolveRequest struct {
	SandboxID string `json:"sandbox_id"`
}

// EgressResolveResponse carries the effective per-sandbox egress policy.
type EgressResolveResponse struct {
	Policy pegress.Policy `json:"policy"`
}

// EgressEventRequest is POST /internal/egress/events (worker -> CP).
type EgressEventRequest struct {
	Event pegress.Event `json:"event"`
}

// PortOpenRequest is POST /internal/sandboxes/{id}/ports (CP -> worker): ask
// the worker to bind 127.0.0.1:<ephemeral> and forward into the sandbox.
type PortOpenRequest struct {
	Port int    `json:"port"`
	Name string `json:"name,omitempty"`
}

// PortOpenResponse returns the host-side binding chosen by the worker.
type PortOpenResponse struct {
	HostPort int    `json:"host_port"`
	Address  string `json:"address"`
}

// PortCloseRequest is DELETE /internal/sandboxes/{id}/ports/{hostPort}
// (CP -> worker).
type PortCloseResponse struct {
	HostPort int `json:"host_port"`
}
