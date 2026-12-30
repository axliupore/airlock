// Package egress bridges the proxy with control-plane policy, quotas, audit
// and daily usage accounting.
package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/axliupore/airlock/internal/control/store"
	pegress "github.com/axliupore/airlock/internal/egress"
	"github.com/axliupore/airlock/internal/obs"
	"github.com/jackc/pgx/v5"
)

// Service resolves egress policies (allowlist + remaining daily byte quota)
// and records proxy events into audit_events / usage_daily / metrics.
type Service struct {
	Store             *store.Store
	Metrics           *obs.Registry
	DefaultAllowHosts []string
	DefaultPorts      []int
	DefaultMaxConns   int
}

// NewService builds a Service with the python template's default allowlist.
func NewService(st *store.Store, metrics *obs.Registry) *Service {
	return &Service{
		Store:   st,
		Metrics: metrics,
		DefaultAllowHosts: []string{
			"pypi.org", "files.pythonhosted.org", "pypi.python.org",
		},
		DefaultPorts:    []int{80, 443},
		DefaultMaxConns: 16,
	}
}

type policyDoc struct {
	Egress struct {
		AllowHosts   []string `json:"allow_hosts"`
		AllowedPorts []int    `json:"allowed_ports"`
		MaxConns     int      `json:"max_conns"`
	} `json:"egress"`
}

// Resolve returns the effective egress policy for a sandbox:
// policy document (tenant override over global default) + remaining daily
// egress bytes from tenant_quotas/usage_daily. A negative MaxBytes signals
// the daily quota is already exhausted (proxy returns 429 quota_exceeded).
func (s *Service) Resolve(ctx context.Context, tenantID, sandboxID string) (pegress.Policy, error) {
	pol := pegress.Policy{
		TenantID: tenantID, SandboxID: sandboxID,
		AllowHosts:   append([]string(nil), s.DefaultAllowHosts...),
		AllowedPorts: append([]int(nil), s.DefaultPorts...),
		MaxConns:     s.DefaultMaxConns,
	}
	var raw []byte
	err := s.Store.Pool.QueryRow(ctx, `SELECT doc FROM policies
		WHERE active = true AND (tenant_id = $1 OR tenant_id IS NULL)
		ORDER BY (tenant_id IS NOT NULL) DESC, version DESC, created_at DESC LIMIT 1`, tenantID).Scan(&raw)
	if err == nil {
		var doc policyDoc
		if jerr := json.Unmarshal(raw, &doc); jerr == nil {
			if len(doc.Egress.AllowHosts) > 0 {
				pol.AllowHosts = doc.Egress.AllowHosts
			}
			if len(doc.Egress.AllowedPorts) > 0 {
				pol.AllowedPorts = doc.Egress.AllowedPorts
			}
			if doc.Egress.MaxConns > 0 {
				pol.MaxConns = doc.Egress.MaxConns
			}
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return pol, err
	}

	quotas := store.DefaultQuotas()
	var qraw []byte
	if err := s.Store.Pool.QueryRow(ctx, `SELECT quotas FROM tenant_quotas WHERE tenant_id=$1`, tenantID).Scan(&qraw); err == nil {
		_ = json.Unmarshal(qraw, &quotas)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return pol, err
	}
	if quotas.EgressBytesPerDay > 0 {
		var used int64
		day := time.Now().UTC().Format("2006-01-02")
		err := s.Store.Pool.QueryRow(ctx, `SELECT egress_bytes FROM usage_daily WHERE tenant_id=$1 AND day=$2::date`, tenantID, day).Scan(&used)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return pol, err
		}
		remaining := quotas.EgressBytesPerDay - used
		if remaining <= 0 {
			pol.MaxBytes = -1
		} else {
			pol.MaxBytes = remaining
		}
	}
	return pol, nil
}

// RecordEvent writes audit + usage_daily + metrics for an allowed/denied
// proxy event.
func (s *Service) RecordEvent(ctx context.Context, ev pegress.Event) error {
	tenantID := ev.TenantID
	sandboxID := ev.SandboxID
	if tenantID == "" && sandboxID != "" {
		_ = s.Store.Pool.QueryRow(ctx, `SELECT tenant_id FROM sandboxes WHERE id=$1`, sandboxID).Scan(&tenantID)
	}
	payload := map[string]any{
		"host": ev.Host, "port": ev.Port, "method": ev.Method,
		"bytes_up": ev.BytesUp, "bytes_down": ev.BytesDown,
		"duration_ms": float64(ev.Duration.Microseconds()) / 1000.0,
	}
	if ev.ClientIP != "" {
		payload["client_ip"] = ev.ClientIP
	}
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if ev.Allowed {
		if err := store.InsertAudit(ctx, tx, tenantID, sandboxID, "egress_allowed", "egress-proxy", payload); err != nil {
			return err
		}
		if tenantID != "" {
			total := ev.BytesUp + ev.BytesDown
			day := ev.Timestamp.UTC().Format("2006-01-02")
			if day == "0001-01-01" {
				day = time.Now().UTC().Format("2006-01-02")
			}
			if _, err := tx.Exec(ctx, `INSERT INTO usage_daily (tenant_id, day, egress_bytes) VALUES ($1,$2::date,$3)
				ON CONFLICT (tenant_id, day) DO UPDATE SET egress_bytes = usage_daily.egress_bytes + EXCLUDED.egress_bytes`,
				tenantID, day, total); err != nil {
				return err
			}
		}
	} else {
		payload["reason"] = ev.Reason
		if err := store.InsertAudit(ctx, tx, tenantID, sandboxID, "egress_denied", "egress-proxy", payload); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if s.Metrics != nil {
		if ev.Allowed {
			s.Metrics.Add("airlock_egress_bytes_total", "Egress bytes", obs.Labels{"direction": "up"}, float64(ev.BytesUp))
			s.Metrics.Add("airlock_egress_bytes_total", "Egress bytes", obs.Labels{"direction": "down"}, float64(ev.BytesDown))
		} else {
			s.Metrics.Inc("airlock_egress_denied_total", "Egress denied requests", obs.Labels{"reason": ev.Reason})
		}
	}
	return nil
}

// CheckAllowed is a convenience used by tests/tools to validate a target
// without opening a connection.
func CheckAllowed(pol pegress.Policy, host string, port int) error {
	ports := map[int]bool{}
	for _, p := range pol.AllowedPorts {
		ports[p] = true
	}
	if len(ports) > 0 && !ports[port] {
		return fmt.Errorf("%s", pegress.ReasonPortNotAllowed)
	}
	if !pegress.HostAllowed(host, pol.AllowHosts) {
		return fmt.Errorf("%s", pegress.ReasonNotAllowlisted)
	}
	return nil
}
