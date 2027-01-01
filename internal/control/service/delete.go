package service

import (
	"context"
	"errors"
	"net/http"

	"github.com/axliupore/airlock/internal/control/store"
	"github.com/jackc/pgx/v5"
)

// DeleteSandboxResponse is returned by DELETE /v1/sandboxes/{id}.
type DeleteSandboxResponse struct {
	ID         string `json:"id"`
	State      string `json:"state"`
	ExitReason string `json:"exit_reason,omitempty"`
}

// DeleteSandbox destroys a tenant's sandbox (idempotent, with epoch fencing
// carried by the lease and verified by the worker).
func (s *Service) DeleteSandbox(ctx context.Context, p store.Principal, id string, force bool) (DeleteSandboxResponse, error) {
	return s.destroySandbox(ctx, p.TenantID, id, force, "user", "api:"+p.KeyID)
}

// DestroyByID is used by the reconciler for TTL expiry (empty tenant skips
// tenant filtering).
func (s *Service) DestroyByID(ctx context.Context, tenantID, id string, force bool, reason, actor string) (DeleteSandboxResponse, error) {
	return s.destroySandbox(ctx, tenantID, id, force, reason, actor)
}

func (s *Service) destroySandbox(ctx context.Context, tenantID, id string, force bool, reason, actor string) (DeleteSandboxResponse, error) {
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return DeleteSandboxResponse{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var state, sbTenant, workerID, exitReason, endpoint string
	var epoch int64
	err = tx.QueryRow(ctx, `SELECT s.state, s.tenant_id, COALESCE(s.worker_id,''), COALESCE(s.exit_reason,''),
		COALESCE(l.epoch,0), COALESCE(w.endpoint,'')
		FROM sandboxes s
		LEFT JOIN leases l ON l.sandbox_id = s.id AND l.worker_id = s.worker_id
		LEFT JOIN workers w ON w.id = s.worker_id
		WHERE s.id=$1 AND ($2='' OR s.tenant_id=$2)
		FOR UPDATE OF s`, id, tenantID).Scan(&state, &sbTenant, &workerID, &exitReason, &epoch, &endpoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return DeleteSandboxResponse{}, errNotFound("sandbox_not_found", "sandbox not found")
	}
	if err != nil {
		return DeleteSandboxResponse{}, err
	}
	switch state {
	case "stopped":
		_ = tx.Commit(ctx)
		return DeleteSandboxResponse{ID: id, State: "stopped", ExitReason: exitReason}, nil
	case "failed":
		_ = tx.Commit(ctx)
		return DeleteSandboxResponse{ID: id, State: "failed", ExitReason: exitReason}, errConflict("sandbox_failed", "sandbox already failed")
	}
	// entering/stopping transition (idempotent for already stopping)
	if state != "stopping" {
		if _, err := tx.Exec(ctx, `UPDATE sandboxes SET state='stopping', updated_at=now() WHERE id=$1 AND state=$2`, id, state); err != nil {
			return DeleteSandboxResponse{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return DeleteSandboxResponse{}, err
	}

	// Worker RPC outside the transaction.
	if workerID != "" && endpoint != "" && epoch > 0 && s.WorkerClient != nil {
		tok, _, err := s.IssueInternalToken(workerID)
		if err != nil {
			return DeleteSandboxResponse{}, err
		}
		wctx, cancel := context.WithTimeout(ctx, s.Config.WorkerCallTimeout)
		werr := s.WorkerClient.DeleteSandbox(wctx, endpoint, tok, id, epoch)
		cancel()
		if werr != nil && !force {
			return DeleteSandboxResponse{}, &APIError{Status: http.StatusBadGateway, Code: "worker_delete_failed", Message: werr.Error()}
		}
	}

	// Finalize stopped + remove lease.
	ftx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return DeleteSandboxResponse{}, err
	}
	defer func() { _ = ftx.Rollback(ctx) }()
	var finalReason string
	err = ftx.QueryRow(ctx, `UPDATE sandboxes
		SET state='stopped',
		    exit_reason = CASE WHEN COALESCE(exit_reason,'')='' THEN $2 ELSE exit_reason END,
		    destroyed_at = COALESCE(destroyed_at, now()), updated_at = now()
		WHERE id=$1 AND state IN ('stopping','creating','ready','running')
		RETURNING COALESCE(exit_reason,''), state`, id, reason).Scan(&finalReason, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		// Concurrent finalize: return current state.
		var curState, curReason string
		_ = ftx.QueryRow(ctx, `SELECT state, COALESCE(exit_reason,'') FROM sandboxes WHERE id=$1`, id).Scan(&curState, &curReason)
		_ = ftx.Commit(ctx)
		return DeleteSandboxResponse{ID: id, State: curState, ExitReason: curReason}, nil
	}
	if err != nil {
		return DeleteSandboxResponse{}, err
	}
	if _, err := ftx.Exec(ctx, `DELETE FROM leases WHERE sandbox_id=$1`, id); err != nil {
		return DeleteSandboxResponse{}, err
	}
	if err := store.InsertAudit(ctx, ftx, sbTenant, id, "sandbox_destroyed", actor, map[string]any{"reason": reason, "force": force}); err != nil {
		return DeleteSandboxResponse{}, err
	}
	if err := ftx.Commit(ctx); err != nil {
		return DeleteSandboxResponse{}, err
	}
	// Tear down any sandbox port forwardings (worker listeners + rows).
	if s.WorkerClient != nil {
		go s.DeleteSandboxPorts(context.Background(), sbTenant, id)
	}
	return DeleteSandboxResponse{ID: id, State: "stopped", ExitReason: finalReason}, nil
}
