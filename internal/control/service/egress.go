package service

import (
	"context"
	"errors"
	"net/http"

	controlegress "github.com/axliupore/airlock/internal/control/egress"
	pegress "github.com/axliupore/airlock/internal/egress"
	"github.com/jackc/pgx/v5"
)

// egressService returns the control-plane egress bridge, lazily building it
// for tests/services constructed without New.
func (s *Service) egressService() *controlegress.Service {
	if s.Egress == nil {
		s.Egress = controlegress.NewService(s.Store, s.Metrics)
	}
	return s.Egress
}

// ResolveEgressPolicy returns the effective egress policy for a sandbox owned
// by workerID. Ownership is validated against the sandboxes table so a
// compromised worker cannot resolve policies for another worker's sandboxes.
func (s *Service) ResolveEgressPolicy(ctx context.Context, workerID, sandboxID string) (pegress.Policy, error) {
	if workerID == "" || sandboxID == "" {
		return pegress.Policy{}, errBadRequest("invalid_request", "worker_id and sandbox_id are required")
	}
	tenantID, owner, err := s.sandboxOwner(ctx, sandboxID)
	if err != nil {
		return pegress.Policy{}, err
	}
	if owner != workerID {
		return pegress.Policy{}, &APIError{Status: http.StatusForbidden, Code: "forbidden", Message: "sandbox does not belong to this worker"}
	}
	return s.egressService().Resolve(ctx, tenantID, sandboxID)
}

// RecordEgressEvent persists one proxy event reported by workerID. The tenant
// is always derived from the sandbox row (never trusted from the worker).
func (s *Service) RecordEgressEvent(ctx context.Context, workerID string, ev pegress.Event) error {
	if workerID == "" {
		return &APIError{Status: http.StatusForbidden, Code: "forbidden", Message: "worker identity is required"}
	}
	if ev.SandboxID == "" {
		return &APIError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "sandbox_id is required for egress events"}
	}
	tenantID, owner, err := s.sandboxOwner(ctx, ev.SandboxID)
	if err != nil {
		return err
	}
	if owner != workerID {
		return &APIError{Status: http.StatusForbidden, Code: "forbidden", Message: "sandbox does not belong to this worker"}
	}
	// Tenant is always derived from the sandbox row, never trusted from the
	// worker-supplied event.
	ev.TenantID = tenantID
	return s.egressService().RecordEvent(ctx, ev)
}

func (s *Service) sandboxOwner(ctx context.Context, sandboxID string) (tenantID, workerID string, err error) {
	err = s.Store.Pool.QueryRow(ctx, `SELECT tenant_id, COALESCE(worker_id,'') FROM sandboxes WHERE id=$1`, sandboxID).Scan(&tenantID, &workerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", &APIError{Status: http.StatusForbidden, Code: "forbidden", Message: "sandbox is not known to this worker"}
	}
	return tenantID, workerID, err
}
