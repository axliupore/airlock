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

// egressDoc mirrors policy.Document.Egress as stored in the policies table.
// AllowHosts is a pointer so an omitted list (nil) is distinguishable from an
// explicit empty list: under default=deny, nil/[] both mean "deny all", and
// only the explicitly listed hosts are allowed.
type egressDoc struct {
	Default        string    `json:"default"`
	AllowHosts     *[]string `json:"allow_hosts"`
	AllowedPorts   []int     `json:"allowed_ports"`
	MaxConns       int       `json:"max_conns"`
	DenyPrivateIP  *bool     `json:"deny_private_ip"`
	DenyMetadataIP *bool     `json:"deny_metadata_ip"`
	MaxBytesPerDay int64     `json:"max_bytes_per_day"`
}

type policyDoc struct {
	Egress *egressDoc `json:"egress"`
}

// Resolve returns the effective egress policy for a sandbox:
// policy document (tenant override over global default) + remaining daily
// egress bytes from tenant_quotas/usage_daily. A negative MaxBytes signals
// the daily quota is already exhausted (proxy returns 429 quota_exceeded).
// QuotaDay pins the UTC day the remaining budget belongs to.
//
// Semantics of the egress policy block:
//   - no egress block at all: built-in default allowlist (pypi) applies;
//   - egress.default = "deny": only hosts in egress.allow_hosts are allowed;
//     an omitted or empty allow_hosts list therefore denies every host;
//   - egress.default = "allow": the host allowlist is not enforced (SSRF,
//     port and byte-quota checks still apply).
func (s *Service) Resolve(ctx context.Context, tenantID, sandboxID string) (pegress.Policy, error) {
	day := time.Now().UTC().Format("2006-01-02")
	pol := pegress.Policy{
		TenantID: tenantID, SandboxID: sandboxID,
		AllowHosts:   append([]string(nil), s.DefaultAllowHosts...),
		AllowedPorts: append([]int(nil), s.DefaultPorts...),
		MaxConns:     s.DefaultMaxConns,
		QuotaDay:     day,
	}
	var policyByteCap int64
	var raw []byte
	err := s.Store.Pool.QueryRow(ctx, `SELECT doc FROM policies
		WHERE active = true AND (tenant_id = $1 OR tenant_id IS NULL)
		ORDER BY (tenant_id IS NOT NULL) DESC, version DESC, created_at DESC LIMIT 1`, tenantID).Scan(&raw)
	if err == nil {
		var jerr error
		pol, policyByteCap, jerr = applyPolicyDoc(pol, raw)
		if jerr != nil {
			return pegress.Policy{}, jerr
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return pegress.Policy{}, err
	}

	quotas := store.DefaultQuotas()
	var qraw []byte
	if err := s.Store.Pool.QueryRow(ctx, `SELECT quotas FROM tenant_quotas WHERE tenant_id=$1`, tenantID).Scan(&qraw); err == nil {
		if uerr := json.Unmarshal(qraw, &quotas); uerr != nil {
			return pegress.Policy{}, fmt.Errorf("egress: stored quotas invalid: %w", uerr)
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return pegress.Policy{}, err
	}
	// Effective daily cap = min(tenant quota, policy max_bytes_per_day).
	var limit int64
	if quotas.EgressBytesPerDay > 0 {
		limit = quotas.EgressBytesPerDay
	}
	if policyByteCap > 0 && (limit == 0 || policyByteCap < limit) {
		limit = policyByteCap
	}
	if limit > 0 {
		var used int64
		err := s.Store.Pool.QueryRow(ctx, `SELECT egress_bytes FROM usage_daily WHERE tenant_id=$1 AND day=$2::date`, tenantID, day).Scan(&used)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return pegress.Policy{}, err
		}
		remaining := limit - used
		if remaining <= 0 {
			pol.MaxBytes = -1
		} else {
			pol.MaxBytes = remaining
		}
	}
	return pol, nil
}

// applyPolicyDoc applies the stored egress policy block to a base policy and
// returns the policy-specific daily byte cap (0 = none). It is separated from
// the DB queries so the policy semantics are unit-testable.
func applyPolicyDoc(pol pegress.Policy, raw []byte) (pegress.Policy, int64, error) {
	var doc policyDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return pol, 0, fmt.Errorf("egress: stored policy invalid: %w", err)
	}
	if doc.Egress == nil {
		return pol, 0, nil // no egress block: built-in defaults
	}
	if doc.Egress.Default == "allow" {
		pol.AllowAllHosts = true
		pol.AllowHosts = nil
	} else {
		// default=deny: an omitted or empty list denies every host.
		pol.AllowHosts = nil
		if doc.Egress.AllowHosts != nil {
			pol.AllowHosts = append([]string(nil), (*doc.Egress.AllowHosts)...)
		}
	}
	if len(doc.Egress.AllowedPorts) > 0 {
		pol.AllowedPorts = append([]int(nil), doc.Egress.AllowedPorts...)
	}
	if doc.Egress.MaxConns > 0 {
		pol.MaxConns = doc.Egress.MaxConns
	}
	if doc.Egress.DenyPrivateIP != nil {
		pol.AllowPrivateIPs = !*doc.Egress.DenyPrivateIP
	}
	if doc.Egress.DenyMetadataIP != nil {
		pol.AllowMetadataIPs = !*doc.Egress.DenyMetadataIP
	}
	var cap int64
	if doc.Egress.MaxBytesPerDay > 0 {
		cap = doc.Egress.MaxBytesPerDay
	}
	return pol, cap, nil
}

// RecordEvent writes audit + usage_daily + metrics for an allowed/denied
// proxy event. Events must identify a tenant or a sandbox; an unresolvable
// sandbox is an error (fail closed rather than writing orphan audit rows).
func (s *Service) RecordEvent(ctx context.Context, ev pegress.Event) error {
	tenantID := ev.TenantID
	sandboxID := ev.SandboxID
	if tenantID == "" && sandboxID != "" {
		if err := s.Store.Pool.QueryRow(ctx, `SELECT tenant_id FROM sandboxes WHERE id=$1`, sandboxID).Scan(&tenantID); err != nil {
			return fmt.Errorf("egress: resolve sandbox tenant: %w", err)
		}
	}
	if tenantID == "" {
		return errors.New("egress: event requires tenant_id or a known sandbox_id")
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
	if !pol.AllowAllHosts && !pegress.HostAllowed(host, pol.AllowHosts) {
		return fmt.Errorf("%s", pegress.ReasonNotAllowlisted)
	}
	return nil
}
