// Package egress implements the host-side HTTP/HTTPS(CONNECT) egress proxy
// with domain allowlists, SSRF / DNS-rebinding protection and byte metering.
package egress

import (
	"context"
	"net"
	"strings"
)

// Denial reasons (DESIGN 6.6).
const (
	ReasonNotAllowlisted = "not_allowlisted"
	ReasonPrivateIP      = "private_ip"
	ReasonMetadataIP     = "metadata_ip"
	ReasonInvalidHost    = "invalid_host"
	ReasonPortNotAllowed = "port_not_allowed"
	ReasonQuotaExceeded  = "quota_exceeded"
	ReasonConnectTimeout = "connect_timeout"
)

// Policy is the effective egress policy for one sandbox/client.
type Policy struct {
	SandboxID    string   `json:"sandbox_id,omitempty"`
	TenantID     string   `json:"tenant_id,omitempty"`
	AllowHosts   []string `json:"allow_hosts,omitempty"`
	AllowedPorts []int    `json:"allowed_ports,omitempty"`
	MaxBytes     int64    `json:"max_bytes,omitempty"` // 0 = unlimited
	MaxConns     int      `json:"max_conns,omitempty"` // 0 = unlimited
}

// Resolver maps a connecting sandbox IP to its effective policy.
type Resolver interface {
	Resolve(ctx context.Context, clientIP net.IP) (Policy, error)
}

// StaticResolver returns the same policy for every client.
type StaticResolver struct{ Policy Policy }

func (r StaticResolver) Resolve(ctx context.Context, clientIP net.IP) (Policy, error) {
	return r.Policy, nil
}

// HostAllowed reports whether host matches any allowlist entry. Entries match
// exactly or as a parent domain (e.g. "pypi.org" allows "files.pypi.org");
// comparison is case-insensitive and ignores a trailing dot. Wildcards like
// "*.example.com" are also accepted.
func HostAllowed(host string, allow []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return false
	}
	for _, raw := range allow {
		a := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if a == "" {
			continue
		}
		if strings.HasPrefix(a, "*.") {
			suffix := a[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
			continue
		}
		if h == a || strings.HasSuffix(h, "."+a) {
			return true
		}
	}
	return false
}

func validHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if strings.ContainsAny(host, " \t\r\n\x00/%\\@") {
		return false
	}
	// IP literals are handled separately; validate hostname labels here.
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return false
		}
		if strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, r := range l {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func validTargetHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	return validHostname(host)
}
