package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/internal/guard"
	"github.com/axliupore/airlock/internal/guard/policy"
	"github.com/jackc/pgx/v5"
)

// LoadPolicy returns the effective guardrail policy for a tenant (tenant
// override over global active policy over builtin defaults) and its digest.
func (s *Service) LoadPolicy(ctx context.Context, tenantID string) (policy.Document, string, error) {
	var raw []byte
	err := s.Store.Pool.QueryRow(ctx, `SELECT doc FROM policies
		WHERE active = true AND (tenant_id = $1 OR tenant_id IS NULL)
		ORDER BY (tenant_id IS NOT NULL) DESC, version DESC, created_at DESC LIMIT 1`, tenantID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		doc := policy.DefaultDocument()
		raw2, digest, merr := policy.MarshalCanonical(doc)
		if merr != nil {
			return policy.Document{}, "", merr
		}
		// Re-load canonical form so the returned doc matches digest semantics.
		doc2, d2, lerr := policy.Load(raw2)
		if lerr != nil {
			return policy.Document{}, "", lerr
		}
		if d2 != "" {
			digest = d2
		}
		return doc2, digest, nil
	}
	if err != nil {
		return policy.Document{}, "", err
	}
	doc, digest, err := policy.Load(raw)
	if err != nil {
		return policy.Document{}, "", fmt.Errorf("stored policy invalid: %w", err)
	}
	return doc, digest, nil
}

// GetPolicy returns the effective policy for the caller's tenant.
func (s *Service) GetPolicy(ctx context.Context, tenantID string) (policy.Document, string, error) {
	return s.LoadPolicy(ctx, tenantID)
}

// PutPolicy validates and activates a policy document (tenant-scoped unless
// global is true). Only admin principals may set global policies; API layer
// enforces scope, this re-checks.
func (s *Service) PutPolicy(ctx context.Context, p store.Principal, global bool, raw []byte) (policy.Document, string, error) {
	if global && !p.HasScope("admin") {
		return policy.Document{}, "", &APIError{Status: http.StatusForbidden, Code: "insufficient_scope", Message: "admin scope required for global policy"}
	}
	doc, digest, err := policy.Load(raw)
	if err != nil {
		return policy.Document{}, "", &APIError{Status: http.StatusBadRequest, Code: "invalid_policy", Message: err.Error()}
	}
	canon, err := json.Marshal(doc)
	if err != nil {
		return policy.Document{}, "", err
	}
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return policy.Document{}, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var tenantArg *string
	if !global {
		t := p.TenantID
		tenantArg = &t
	}
	if _, err := tx.Exec(ctx, `UPDATE policies SET active=false WHERE tenant_id IS NOT DISTINCT FROM $1 AND active=true`, tenantArg); err != nil {
		return policy.Document{}, "", err
	}
	var version int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(version),0)+1 FROM policies WHERE tenant_id IS NOT DISTINCT FROM $1`, tenantArg).Scan(&version); err != nil {
		return policy.Document{}, "", err
	}
	id := randomID("pol_", 8)
	if _, err := tx.Exec(ctx, `INSERT INTO policies (id, tenant_id, version, doc, active, created_at) VALUES ($1,$2,$3,$4,true,now())`,
		id, tenantArg, version, canon); err != nil {
		return policy.Document{}, "", err
	}
	if err := store.InsertAudit(ctx, tx, p.TenantID, "", "policy_updated", "api:"+p.KeyID, map[string]any{
		"policy_id": id, "version": version, "digest": digest, "global": global,
	}); err != nil {
		return policy.Document{}, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return policy.Document{}, "", err
	}
	return doc, digest, nil
}

func policySummary(doc policy.Document) string {
	parts := []string{"static_rules=" + doc.Defaults.StaticRules}
	for k, v := range doc.Defaults.OnStaticTags {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, ",")
}

func insertDecisionTx(ctx context.Context, tx pgx.Tx, tenantID, sandboxID, execID, source, decision, reason string, tags []string) (string, error) {
	if tags == nil {
		tags = []string{}
	}
	tagsJSON, _ := json.Marshal(tags)
	id := randomID("dec_", 8)
	_, err := tx.Exec(ctx, `INSERT INTO decisions (id, tenant_id, sandbox_id, exec_id, source, decision, reason, tags)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, id, tenantID, nullable(sandboxID), nullable(execID), source, decision, reason, tagsJSON)
	return id, err
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (s *Service) recordDecisionMetric(decision, source string) {
	if s.Metrics != nil {
		s.Metrics.Inc("airlock_guardrail_decisions_total", "Guardrail decisions", obsLabels("decision", decision, "source", source))
	}
}

// ReviewExec runs the guardrail pipeline (static -> policy -> optional LLM),
// handles atomic approval consumption/replay and records decisions + audit.
func (s *Service) ReviewExec(ctx context.Context, workerID string, req execsvc.ReviewRequest) (execsvc.ReviewResponse, error) {
	if req.TenantID == "" || req.SandboxID == "" || req.ExecID == "" || len(req.Cmd) == 0 {
		return execsvc.ReviewResponse{}, errBadRequest("invalid_request", "tenant_id, sandbox_id, exec_id and cmd are required")
	}
	// A worker may only review execs for sandboxes it currently owns in the
	// tenant it claims to act for. Without this a worker token could open
	// approvals, consume approved ones, or write decisions/audit for another
	// tenant's sandbox.
	var sbTenant, sbWorker string
	err := s.Store.Pool.QueryRow(ctx, `SELECT tenant_id, COALESCE(worker_id,'') FROM sandboxes WHERE id=$1`, req.SandboxID).Scan(&sbTenant, &sbWorker)
	if errors.Is(err, pgx.ErrNoRows) {
		return execsvc.ReviewResponse{}, errForbidden("sandbox_forbidden", "sandbox does not belong to this worker")
	}
	if err != nil {
		return execsvc.ReviewResponse{}, err
	}
	if sbTenant != req.TenantID || sbWorker != workerID {
		return execsvc.ReviewResponse{}, errForbidden("sandbox_forbidden", "sandbox does not belong to this worker or tenant")
	}
	doc, digest, err := s.LoadPolicy(ctx, req.TenantID)
	if err != nil {
		return execsvc.ReviewResponse{}, err
	}
	engine := s.Guard
	if engine == nil {
		engine = &guard.Engine{Metrics: s.Metrics}
	}
	dec := engine.Evaluate(ctx, doc, digest, guard.Input{
		Tenant: req.TenantID, Template: "", Sandbox: req.SandboxID,
		Argv: req.Cmd, Cwd: req.Cwd, EnvDigest: req.EnvDigest,
		ReferencedFileDigests: req.ReferencedFileDigests,
		RecentCommands:        req.RecentCommands,
		PolicySummary:         policySummary(doc),
	})

	// allow / deny are recorded directly (no approval).
	if dec.Action != policy.ActionRequireApproval {
		tx, err := s.Store.Pool.Begin(ctx)
		if err != nil {
			return execsvc.ReviewResponse{}, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if dec.Action == policy.ActionAllow {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "execquota:"+req.TenantID); err != nil {
				return execsvc.ReviewResponse{}, err
			}
			limited, qerr := s.checkExecQuotaTx(ctx, tx, req.TenantID, workerID, req, dec.CommandHash)
			if qerr != nil {
				return execsvc.ReviewResponse{}, qerr
			}
			if limited != nil {
				if cerr := tx.Commit(ctx); cerr != nil {
					return execsvc.ReviewResponse{}, cerr
				}
				return *limited, nil
			}
		}
		decID, err := insertDecisionTx(ctx, tx, req.TenantID, req.SandboxID, req.ExecID, dec.Source, dec.Action, dec.Reason, dec.Tags)
		if err != nil {
			return execsvc.ReviewResponse{}, err
		}
		if err := store.InsertAudit(ctx, tx, req.TenantID, req.SandboxID, "guardrail_decision", "worker:"+workerID, map[string]any{
			"decision_id": decID, "decision": dec.Action, "source": dec.Source, "reason": dec.Reason,
			"tags": dec.Tags, "cmd_hash": dec.CommandHash, "exec_id": req.ExecID,
		}); err != nil {
			return execsvc.ReviewResponse{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return execsvc.ReviewResponse{}, err
		}
		s.recordDecisionMetric(dec.Action, dec.Source)
		resp := execsvc.ReviewResponse{Decision: dec.Action, DecisionID: decID, Reason: dec.Reason, Tags: dec.Tags}
		if dec.Action == policy.ActionDeny {
			resp.Code = "guardrail_denied"
		}
		return resp, nil
	}

	// require_approval: try to atomically consume an approved, unexpired,
	// matching approval in the same transaction; otherwise create/reuse a
	// pending approval.
	requester := req.Requester
	if requester == "" {
		requester = "sandbox:" + req.SandboxID
	}
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return execsvc.ReviewResponse{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "execquota:"+req.TenantID); err != nil {
		return execsvc.ReviewResponse{}, err
	}
	var approvalID string
	var candidateID string
	err = tx.QueryRow(ctx, `SELECT id FROM approvals
		WHERE tenant_id=$1 AND sandbox_id=$2 AND cmd_hash=$3
		  AND status='approved' AND consumed_at IS NULL
		  AND (expires_at IS NULL OR expires_at > now())
		ORDER BY decided_at ASC NULLS LAST, id ASC
		LIMIT 1 FOR UPDATE SKIP LOCKED`, req.TenantID, req.SandboxID, dec.CommandHash).Scan(&candidateID)
	if err == nil {
		// Consuming an approved command counts as an exec start, so enforce
		// the rate limit before consuming the single-use approval.
		limited, qerr := s.checkExecQuotaTx(ctx, tx, req.TenantID, workerID, req, dec.CommandHash)
		if qerr != nil {
			return execsvc.ReviewResponse{}, qerr
		}
		if limited != nil {
			if cerr := tx.Commit(ctx); cerr != nil {
				return execsvc.ReviewResponse{}, cerr
			}
			return *limited, nil
		}
		tag, uerr := tx.Exec(ctx, `UPDATE approvals SET status='consumed', consumed_at=now()
			WHERE id=$1 AND status='approved' AND consumed_at IS NULL`, candidateID)
		if uerr != nil {
			return execsvc.ReviewResponse{}, uerr
		}
		if tag.RowsAffected() != 1 {
			return execsvc.ReviewResponse{}, errConflict("approval_not_pending", "approval was modified concurrently")
		}
		approvalID = candidateID
		// Consumed exactly once: allow this exec.
		reason := "approval_consumed:" + approvalID
		decID, derr := insertDecisionTx(ctx, tx, req.TenantID, req.SandboxID, req.ExecID, "approval", "allow", reason, dec.Tags)
		if derr != nil {
			return execsvc.ReviewResponse{}, derr
		}
		if aerr := store.InsertAudit(ctx, tx, req.TenantID, req.SandboxID, "guardrail_decision", "worker:"+workerID, map[string]any{
			"decision_id": decID, "decision": "allow", "source": "approval", "reason": reason,
			"approval_id": approvalID, "cmd_hash": dec.CommandHash, "exec_id": req.ExecID,
		}); aerr != nil {
			return execsvc.ReviewResponse{}, aerr
		}
		if cerr := tx.Commit(ctx); cerr != nil {
			return execsvc.ReviewResponse{}, cerr
		}
		s.recordDecisionMetric("allow", "approval")
		return execsvc.ReviewResponse{Decision: "allow", DecisionID: decID, Reason: reason, Tags: dec.Tags}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return execsvc.ReviewResponse{}, err
	}

	// No consumable approved approval: find existing pending or create one.
	err = tx.QueryRow(ctx, `SELECT id FROM approvals
		WHERE tenant_id=$1 AND sandbox_id=$2 AND cmd_hash=$3 AND status='pending'
		  AND (expires_at IS NULL OR expires_at > now())
		ORDER BY created_at DESC, id DESC LIMIT 1 FOR UPDATE`, req.TenantID, req.SandboxID, dec.CommandHash).Scan(&approvalID)
	if errors.Is(err, pgx.ErrNoRows) {
		approvalID = randomID("apr_", 8)
		requestPayload, _ := json.Marshal(map[string]any{
			"argv": req.Cmd, "cwd": req.Cwd, "env_digest": req.EnvDigest,
			"referenced_files": req.ReferencedFileDigests, "tags": dec.Tags,
			"reason": dec.Reason, "exec_id": req.ExecID,
		})
		ttl := doc.Defaults.ApprovalTTL.Duration()
		if ttl <= 0 {
			ttl = 10 * time.Minute
		}
		if _, err := tx.Exec(ctx, `INSERT INTO approvals (id, tenant_id, sandbox_id, requested_by, cmd_hash, request, status, expires_at, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,'pending',$7,now())`,
			approvalID, req.TenantID, req.SandboxID, requester, dec.CommandHash, requestPayload, s.now().Add(ttl)); err != nil {
			return execsvc.ReviewResponse{}, err
		}
	} else if err != nil {
		return execsvc.ReviewResponse{}, err
	}

	decID, err := insertDecisionTx(ctx, tx, req.TenantID, req.SandboxID, req.ExecID, dec.Source, "require_approval", dec.Reason, dec.Tags)
	if err != nil {
		return execsvc.ReviewResponse{}, err
	}
	if err := store.InsertAudit(ctx, tx, req.TenantID, req.SandboxID, "guardrail_decision", "worker:"+workerID, map[string]any{
		"decision_id": decID, "decision": "require_approval", "source": dec.Source,
		"reason": dec.Reason, "tags": dec.Tags, "cmd_hash": dec.CommandHash,
		"approval_id": approvalID, "exec_id": req.ExecID,
	}); err != nil {
		return execsvc.ReviewResponse{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return execsvc.ReviewResponse{}, err
	}
	s.recordDecisionMetric("require_approval", dec.Source)
	return execsvc.ReviewResponse{
		Decision: "require_approval", DecisionID: decID, Reason: dec.Reason, Tags: dec.Tags,
		Code: "approval_required", ApprovalRequired: true, ApprovalID: approvalID,
	}, nil
}

// loadExecPerMinTx returns the tenant's exec_per_min quota, falling back to
// defaults when the tenant has no explicit quota row.
func loadExecPerMinTx(ctx context.Context, tx pgx.Tx, tenantID string) (int64, error) {
	quotas := store.DefaultQuotas()
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT quotas FROM tenant_quotas WHERE tenant_id=$1`, tenantID).Scan(&raw)
	if err == nil && len(raw) > 0 {
		if jerr := json.Unmarshal(raw, &quotas); jerr != nil {
			return 0, fmt.Errorf("invalid tenant quotas: %w", jerr)
		}
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, err
	}
	return quotas.ExecPerMin, nil
}

// checkExecQuotaTx enforces exec_per_min inside tx. Callers must hold the
// per-tenant exec quota advisory lock so concurrent reviews cannot oversell
// the budget. Allowed exec starts are counted from the guardrail_decision
// audit events written atomically with each allow decision.
func (s *Service) checkExecQuotaTx(ctx context.Context, tx pgx.Tx, tenantID, workerID string, req execsvc.ReviewRequest, cmdHash string) (*execsvc.ReviewResponse, error) {
	limit, err := loadExecPerMinTx(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	var used int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_events
		WHERE tenant_id=$1 AND kind='guardrail_decision'
		  AND payload->>'decision'='allow'
		  AND created_at > now() - interval '1 minute'`, tenantID).Scan(&used); err != nil {
		return nil, err
	}
	if used < limit {
		return nil, nil
	}
	reason := fmt.Sprintf("exec_per_min quota exceeded: limit %d per minute", limit)
	if err := store.InsertAudit(ctx, tx, tenantID, req.SandboxID, "exec_quota_exceeded", "worker:"+workerID, map[string]any{
		"limit": limit, "used": used, "exec_id": req.ExecID, "cmd_hash": cmdHash,
	}); err != nil {
		return nil, err
	}
	return &execsvc.ReviewResponse{Decision: "deny", Code: "quota_exceeded", Reason: reason}, nil
}

// Approval is the API view of the approvals table.
type Approval struct {
	ID          string          `json:"id"`
	TenantID    string          `json:"tenant_id"`
	SandboxID   string          `json:"sandbox_id,omitempty"`
	RequestedBy string          `json:"requested_by"`
	CmdHash     string          `json:"cmd_hash"`
	Request     json.RawMessage `json:"request,omitempty"`
	Status      string          `json:"status"`
	ExpiresAt   *time.Time      `json:"expires_at,omitempty"`
	ConsumedAt  *time.Time      `json:"consumed_at,omitempty"`
	DecidedBy   string          `json:"decided_by,omitempty"`
	DecidedAt   *time.Time      `json:"decided_at,omitempty"`
	Note        string          `json:"note,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
}

const approvalSelect = `SELECT id, tenant_id, COALESCE(sandbox_id,''), requested_by, COALESCE(cmd_hash,''),
	COALESCE(request,'{}'::jsonb), status, expires_at, consumed_at, COALESCE(decided_by,''), decided_at,
	COALESCE(note,''), created_at FROM approvals`

func scanApproval(row pgx.Row) (Approval, error) {
	var a Approval
	err := row.Scan(&a.ID, &a.TenantID, &a.SandboxID, &a.RequestedBy, &a.CmdHash, &a.Request,
		&a.Status, &a.ExpiresAt, &a.ConsumedAt, &a.DecidedBy, &a.DecidedAt, &a.Note, &a.CreatedAt)
	return a, err
}

// ListApprovals lists tenant approvals optionally filtered by status.
func (s *Service) ListApprovals(ctx context.Context, tenantID, status string, limit int) ([]Approval, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	var rows pgx.Rows
	var err error
	if status != "" {
		rows, err = s.Store.Pool.Query(ctx, approvalSelect+` WHERE tenant_id=$1 AND status=$2 ORDER BY created_at DESC, id DESC LIMIT $3`, tenantID, status, limit)
	} else {
		rows, err = s.Store.Pool.Query(ctx, approvalSelect+` WHERE tenant_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2`, tenantID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DecideApproval approves/denies a pending approval. It enforces
// require_distinct_approver from the tenant policy (403 self_approval_forbidden)
// and records decided_by/decided_at/note + audit.
func (s *Service) DecideApproval(ctx context.Context, p store.Principal, id string, approve bool, note string) (Approval, error) {
	doc, _, err := s.LoadPolicy(ctx, p.TenantID)
	if err != nil {
		return Approval{}, err
	}
	actor := "api:" + p.KeyID
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return Approval{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	a, err := scanApproval(tx.QueryRow(ctx, approvalSelect+` WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, id, p.TenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Approval{}, errNotFound("approval_not_found", "approval not found")
	}
	if err != nil {
		return Approval{}, err
	}
	// Expired approvals are reported consistently whether the reconcile reaper
	// already flipped the row to "expired" or we are the first to observe the
	// deadline. Expiry is audited exactly once (here or by the reaper).
	expired := a.Status == "expired" || (a.Status == "pending" && a.ExpiresAt != nil && !a.ExpiresAt.After(s.now()))
	if expired {
		if a.Status == "pending" {
			if _, err := tx.Exec(ctx, `UPDATE approvals SET status='expired' WHERE id=$1 AND status='pending'`, id); err != nil {
				return Approval{}, err
			}
			if err := store.InsertAudit(ctx, tx, p.TenantID, a.SandboxID, "approval_expired", actor, map[string]any{"approval_id": id}); err != nil {
				return Approval{}, err
			}
			if err := tx.Commit(ctx); err != nil {
				return Approval{}, err
			}
		}
		return Approval{}, errConflict("approval_expired", "approval has expired")
	}
	if a.Status != "pending" {
		return Approval{}, errConflict("approval_not_pending", fmt.Sprintf("approval status is %q", a.Status))
	}
	if doc.Defaults.RequireDistinctApprover && actor == a.RequestedBy {
		_ = store.InsertAudit(ctx, tx, p.TenantID, a.SandboxID, "approval_self_denied", actor, map[string]any{"approval_id": id, "requested_by": a.RequestedBy})
		_ = tx.Commit(ctx)
		return Approval{}, &APIError{Status: http.StatusForbidden, Code: "self_approval_forbidden", Message: "approver must differ from requester when require_distinct_approver is enabled"}
	}
	newStatus := "denied"
	if approve {
		newStatus = "approved"
	}
	updated, err := scanApproval(tx.QueryRow(ctx, `UPDATE approvals SET status=$3, decided_by=$4, decided_at=now(), note=$5
		WHERE id=$1 AND tenant_id=$2 AND status='pending'
		RETURNING id, tenant_id, COALESCE(sandbox_id,''), requested_by, COALESCE(cmd_hash,''),
			COALESCE(request,'{}'::jsonb), status, expires_at, consumed_at, COALESCE(decided_by,''), decided_at,
			COALESCE(note,''), created_at`, id, p.TenantID, newStatus, actor, note))
	if errors.Is(err, pgx.ErrNoRows) {
		return Approval{}, errConflict("approval_not_pending", "approval was modified concurrently")
	}
	if err != nil {
		return Approval{}, err
	}
	if err := store.InsertAudit(ctx, tx, p.TenantID, a.SandboxID, "approval_decided", actor, map[string]any{
		"approval_id": id, "status": newStatus, "note": note, "requested_by": a.RequestedBy, "cmd_hash": a.CmdHash,
	}); err != nil {
		return Approval{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Approval{}, err
	}
	return updated, nil
}

// AuditEvent is one row of audit_events.
type AuditEvent struct {
	ID        int64           `json:"id"`
	TenantID  string          `json:"tenant_id,omitempty"`
	SandboxID string          `json:"sandbox_id,omitempty"`
	Kind      string          `json:"kind"`
	Actor     string          `json:"actor,omitempty"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

// ListAudit returns audit events (tenant-scoped) since id, ascending.
func (s *Service) ListAudit(ctx context.Context, tenantID, sandboxID, kind string, sinceID int64, limit int) ([]AuditEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	args := []any{tenantID, sinceID}
	q := `SELECT id, COALESCE(tenant_id,''), COALESCE(sandbox_id,''), kind, COALESCE(actor,''), payload, created_at
		FROM audit_events WHERE tenant_id=$1 AND id > $2`
	if sandboxID != "" {
		args = append(args, sandboxID)
		q += fmt.Sprintf(" AND sandbox_id=$%d", len(args))
	}
	if kind != "" {
		args = append(args, kind)
		q += fmt.Sprintf(" AND kind=$%d", len(args))
	}
	args = append(args, limit)
	q += fmt.Sprintf(" ORDER BY id ASC LIMIT $%d", len(args))
	rows, err := s.Store.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.TenantID, &e.SandboxID, &e.Kind, &e.Actor, &e.Payload, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DecisionRecord is one row of decisions.
type DecisionRecord struct {
	ID        string          `json:"id"`
	TenantID  string          `json:"tenant_id"`
	SandboxID string          `json:"sandbox_id,omitempty"`
	ExecID    string          `json:"exec_id,omitempty"`
	Source    string          `json:"source"`
	Decision  string          `json:"decision"`
	Reason    string          `json:"reason,omitempty"`
	Tags      json.RawMessage `json:"tags"`
	CreatedAt time.Time       `json:"created_at"`
}

// ListDecisions returns recent guardrail decisions for a tenant.
func (s *Service) ListDecisions(ctx context.Context, tenantID, sandboxID string, limit int) ([]DecisionRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	args := []any{tenantID}
	q := `SELECT id, tenant_id, COALESCE(sandbox_id,''), COALESCE(exec_id,''), source, decision, COALESCE(reason,''), tags, created_at
		FROM decisions WHERE tenant_id=$1`
	if sandboxID != "" {
		args = append(args, sandboxID)
		q += fmt.Sprintf(" AND sandbox_id=$%d", len(args))
	}
	args = append(args, limit)
	q += fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d", len(args))
	rows, err := s.Store.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DecisionRecord{}
	for rows.Next() {
		var d DecisionRecord
		if err := rows.Scan(&d.ID, &d.TenantID, &d.SandboxID, &d.ExecID, &d.Source, &d.Decision, &d.Reason, &d.Tags, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
