package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/store"
	"github.com/jackc/pgx/v5"
)

// PortMapping is one sandbox port forwarding: the worker bound
// 127.0.0.1:<HostPort> and forwards into the sandbox on SandboxPort.
type PortMapping struct {
	ID          string    `json:"id"`
	SandboxID   string    `json:"sandbox_id"`
	SandboxPort int       `json:"sandbox_port"`
	HostPort    int       `json:"host_port"`
	Address     string    `json:"address"`
	CreatedAt   time.Time `json:"created_at"`
}

func (s *Service) portTarget(ctx context.Context, tenantID, id string) (state, endpoint, workerID string, err error) {
	err = s.Store.Pool.QueryRow(ctx, `SELECT s.state, COALESCE(w.endpoint,''), COALESCE(s.worker_id,'')
		FROM sandboxes s LEFT JOIN workers w ON w.id=s.worker_id WHERE s.id=$1 AND s.tenant_id=$2`, id, tenantID).
		Scan(&state, &endpoint, &workerID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "", errNotFound("sandbox_not_found", "sandbox not found")
	}
	if err != nil {
		return "", "", "", err
	}
	if state != "ready" && state != "running" {
		return "", "", "", errConflict("sandbox_not_active", fmt.Sprintf("sandbox state %q cannot manage ports", state))
	}
	if endpoint == "" {
		return "", "", "", &APIError{Status: http.StatusServiceUnavailable, Code: "worker_unavailable", Message: "sandbox worker endpoint unavailable"}
	}
	return state, strings.TrimRight(endpoint, "/"), workerID, nil
}

// OpenSandboxPort exposes one sandbox TCP port on the worker host (127.0.0.1).
// The worker picks the ephemeral host port; the mapping is recorded in
// sandbox_ports and audited.
func (s *Service) OpenSandboxPort(ctx context.Context, p store.Principal, id string, port int) (PortMapping, error) {
	if port < 1 || port > 65535 {
		return PortMapping{}, errBadRequest("invalid_request", "port must be 1-65535")
	}
	_, endpoint, workerID, err := s.portTarget(ctx, p.TenantID, id)
	if err != nil {
		return PortMapping{}, err
	}
	var existing int
	if err := s.Store.Pool.QueryRow(ctx, `SELECT count(*) FROM sandbox_ports WHERE sandbox_id=$1`, id).Scan(&existing); err != nil {
		return PortMapping{}, err
	}
	if existing >= s.Config.MaxPortsPerSandbox {
		return PortMapping{}, errBadRequest("port_limit_reached", fmt.Sprintf("at most %d ports per sandbox", s.Config.MaxPortsPerSandbox))
	}
	internalTok, _, err := s.IssueInternalToken(workerID)
	if err != nil {
		return PortMapping{}, err
	}
	wctx, cancel := context.WithTimeout(ctx, s.Config.WorkerCallTimeout)
	defer cancel()
	resp, err := s.WorkerClient.OpenPort(wctx, endpoint, internalTok, id, execsvc.PortOpenRequest{Port: port})
	if err != nil {
		return PortMapping{}, &APIError{Status: http.StatusBadGateway, Code: "worker_port_failed", Message: err.Error()}
	}
	now := s.now()
	pfID := randomID("prt_", 8)
	if _, err := s.Store.Pool.Exec(ctx, `INSERT INTO sandbox_ports (id, tenant_id, sandbox_id, sandbox_port, host_port, created_at)
		VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (sandbox_id, sandbox_port) DO NOTHING`,
		pfID, p.TenantID, id, port, resp.HostPort, now); err != nil {
		// Roll the worker listener back so we never leak a live forwarding.
		rctx, rcancel := context.WithTimeout(context.Background(), s.Config.WorkerCallTimeout)
		_ = s.WorkerClient.ClosePort(rctx, endpoint, internalTok, id, resp.HostPort)
		rcancel()
		return PortMapping{}, err
	}
	_ = store.InsertAudit(ctx, s.Store.Pool, p.TenantID, p.KeyID, "sandbox_port_opened", "sandbox:"+id,
		map[string]any{"sandbox_port": port, "host_port": resp.HostPort})
	return PortMapping{
		ID: pfID, SandboxID: id, SandboxPort: port, HostPort: resp.HostPort,
		Address: resp.Address, CreatedAt: now,
	}, nil
}

// CloseSandboxPort stops one forwarding and removes its record.
func (s *Service) CloseSandboxPort(ctx context.Context, p store.Principal, id string, hostPort int) (PortMapping, error) {
	_, endpoint, workerID, err := s.portTarget(ctx, p.TenantID, id)
	if err != nil {
		return PortMapping{}, err
	}
	var row PortMapping
	err = s.Store.Pool.QueryRow(ctx, `SELECT id, sandbox_port, host_port, created_at FROM sandbox_ports
		WHERE sandbox_id=$1 AND host_port=$2`, id, hostPort).
		Scan(&row.ID, &row.SandboxPort, &row.HostPort, &row.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return PortMapping{}, errNotFound("port_not_found", "no such port forwarding")
	}
	if err != nil {
		return PortMapping{}, err
	}
	row.SandboxID = id
	internalTok, _, err := s.IssueInternalToken(workerID)
	if err != nil {
		return PortMapping{}, err
	}
	wctx, cancel := context.WithTimeout(ctx, s.Config.WorkerCallTimeout)
	defer cancel()
	if err := s.WorkerClient.ClosePort(wctx, endpoint, internalTok, id, hostPort); err != nil {
		return PortMapping{}, &APIError{Status: http.StatusBadGateway, Code: "worker_port_failed", Message: err.Error()}
	}
	if _, err := s.Store.Pool.Exec(ctx, `DELETE FROM sandbox_ports WHERE id=$1`, row.ID); err != nil {
		return PortMapping{}, err
	}
	_ = store.InsertAudit(ctx, s.Store.Pool, p.TenantID, p.KeyID, "sandbox_port_closed", "sandbox:"+id,
		map[string]any{"sandbox_port": row.SandboxPort, "host_port": hostPort})
	return row, nil
}

// ListSandboxPorts returns the recorded port forwardings of a sandbox.
func (s *Service) ListSandboxPorts(ctx context.Context, p store.Principal, id string) ([]PortMapping, error) {
	rows, err := s.Store.Pool.Query(ctx, `SELECT id, sandbox_port, host_port, created_at FROM sandbox_ports
		WHERE sandbox_id=$1 ORDER BY created_at`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PortMapping{}
	for rows.Next() {
		var m PortMapping
		if err := rows.Scan(&m.ID, &m.SandboxPort, &m.HostPort, &m.CreatedAt); err != nil {
			return nil, err
		}
		m.SandboxID = id
		m.Address = fmt.Sprintf("127.0.0.1:%d", m.HostPort)
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteSandboxPorts tears down all forwardings of a sandbox (destroy path;
// called when the sandbox leaves the active states). Worker failures are
// ignored: the listeners die with the sandbox anyway.
func (s *Service) DeleteSandboxPorts(ctx context.Context, tenantID, id string) {
	rows, err := s.Store.Pool.Query(ctx, `SELECT host_port, COALESCE(s.worker_id,''), COALESCE(w.endpoint,'')
		FROM sandbox_ports sp JOIN sandboxes s ON s.id=sp.sandbox_id LEFT JOIN workers w ON w.id=s.worker_id
		WHERE sp.sandbox_id=$1`, id)
	if err != nil {
		return
	}
	type entry struct {
		hostPort int
		workerID string
		endpoint string
	}
	var entries []entry
	for rows.Next() {
		var e entry
		if rows.Scan(&e.hostPort, &e.workerID, &e.endpoint) == nil {
			entries = append(entries, e)
		}
	}
	rows.Close()
	for _, e := range entries {
		if e.workerID == "" || e.endpoint == "" {
			continue
		}
		if tok, _, terr := s.IssueInternalToken(e.workerID); terr == nil {
			rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.WorkerClient.ClosePort(rctx, strings.TrimRight(e.endpoint, "/"), tok, id, e.hostPort)
			cancel()
		}
	}
	_, _ = s.Store.Pool.Exec(ctx, `DELETE FROM sandbox_ports WHERE sandbox_id=$1`, id)
}
