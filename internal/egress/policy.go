// Package egress implements the host-side HTTP/HTTPS(CONNECT) egress proxy
// with domain allowlists, SSRF / DNS-rebinding protection and byte metering.
package egress

import (
	"context"
	"net"
	"strings"

	"golang.org/x/net/idna"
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
	// ReasonSNIMismatch is returned when the TLS SNI inside a CONNECT tunnel
	// does not match the allowlisted CONNECT target host.
	ReasonSNIMismatch = "sni_mismatch"
	// ReasonSNIRequired is returned when a CONNECT tunnel carries plaintext
	// (non-TLS) traffic or a TLS ClientHello without SNI and the policy did not
	// explicitly opt in to plaintext CONNECT.
	ReasonSNIRequired = "sni_required"
)

// Policy is the effective egress policy for one sandbox/client.
type Policy struct {
	SandboxID    string   `json:"sandbox_id,omitempty"`
	TenantID     string   `json:"tenant_id,omitempty"`
	AllowHosts   []string `json:"allow_hosts,omitempty"`
	AllowedPorts []int    `json:"allowed_ports,omitempty"`
	// AllowAllHosts disables the host allowlist (policy egress.default=allow).
	// SSRF, port and quota checks still apply.
	AllowAllHosts bool `json:"allow_all_hosts,omitempty"`
	// MaxBytes is the remaining egress byte budget for the current UTC day
	// (0 = unlimited, negative = already exhausted). The control plane
	// resolves it as dailyLimit - usage_daily. The proxy enforces it as a
	// hard cap shared by all concurrent connections of the sandbox on this
	// worker: the first resolved budget of a day becomes the day's baseline
	// and later lower "remaining" values (which already subtract bytes this
	// proxy reported) do not double-count them.
	MaxBytes int64 `json:"max_bytes,omitempty"`
	MaxConns int   `json:"max_conns,omitempty"` // 0 = unlimited
	// QuotaDay pins the UTC day ("2006-01-02") the budget belongs to. When
	// empty the proxy uses the current UTC date. The control plane sets it so
	// metering and quota enforcement agree on day boundaries.
	QuotaDay string `json:"quota_day,omitempty"`
	// AllowPrivateIPs relaxes the default SSRF denial of private/loopback/
	// reserved addresses. Set only when a policy explicitly disables
	// egress.deny_private_ip.
	AllowPrivateIPs bool `json:"allow_private_ips,omitempty"`
	// AllowMetadataIPs relaxes the denial of the cloud metadata address. Set
	// only when a policy explicitly disables egress.deny_metadata_ip.
	AllowMetadataIPs bool `json:"allow_metadata_ips,omitempty"`
	// AllowPlaintextConnect permits non-TLS traffic inside a CONNECT tunnel
	// (or TLS without SNI). It exists for development/tests only and defaults
	// to false: CONNECT requires a ClientHello whose SNI equals the target.
	AllowPlaintextConnect bool `json:"allow_plaintext_connect,omitempty"`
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

// normalizeHost canonicalises a host for comparison: lower case, no trailing
// dot, brackets removed for IP literals, IPv4/IPv6 in canonical form, and
// internationalised names converted to punycode (A-label). It returns
// ("", false) for empty or un-normalisable names.
func normalizeHost(h string) (string, bool) {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", false
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), true
	}
	for i := 0; i < len(h); i++ {
		if h[i] >= 0x80 {
			a, err := idna.Lookup.ToASCII(h)
			if err != nil {
				return "", false
			}
			h = strings.ToLower(a)
			break
		}
	}
	return h, true
}

// HostAllowed reports whether host matches any allowlist entry. Entries match
// exactly or as a parent domain (e.g. "pypi.org" allows "files.pypi.org");
// comparison is case-insensitive, ignores a trailing dot and normalises IDNA
// and IPv6 literals. Wildcards like "*.example.com" are also accepted.
func HostAllowed(host string, allow []string) bool {
	h, ok := normalizeHost(host)
	if !ok || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return false
	}
	for _, raw := range allow {
		a, ok := normalizeHost(raw)
		if !ok || a == "" {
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
