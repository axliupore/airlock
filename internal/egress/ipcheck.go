package egress

import (
	"net"
)

var (
	metadataV4 = net.IPv4(169, 254, 169, 254).To4()
	// Special-purpose IPv4 ranges rejected for SSRF protection.
	blockedV4 = []*net.IPNet{
		mustCIDR("0.0.0.0/8"),
		mustCIDR("10.0.0.0/8"),
		mustCIDR("100.64.0.0/10"),
		mustCIDR("127.0.0.0/8"),
		mustCIDR("169.254.0.0/16"),
		mustCIDR("172.16.0.0/12"),
		mustCIDR("192.0.0.0/24"),
		mustCIDR("192.0.2.0/24"),
		mustCIDR("192.168.0.0/16"),
		mustCIDR("198.18.0.0/15"),
		mustCIDR("198.51.100.0/24"),
		mustCIDR("203.0.113.0/24"),
		mustCIDR("224.0.0.0/4"), // multicast
		mustCIDR("240.0.0.0/4"), // reserved + broadcast
	}
	blockedV6 = []*net.IPNet{
		mustCIDR("::/128"),         // unspecified
		mustCIDR("::1/128"),        // loopback
		mustCIDR("::/96"),          // IPv4-compatible (deprecated; can alias private v4)
		mustCIDR("64:ff9b::/96"),   // NAT64 (could map to private IPv4)
		mustCIDR("64:ff9b:1::/48"), // local-use NAT64
		mustCIDR("100::/64"),       // discard-only
		mustCIDR("2001::/32"),      // Teredo
		mustCIDR("2001:db8::/32"),  // documentation
		mustCIDR("2002::/16"),      // 6to4 (embeds arbitrary IPv4)
		mustCIDR("fc00::/7"),       // ULA
		mustCIDR("fe80::/10"),      // link-local
		mustCIDR("fec0::/10"),      // site-local (deprecated)
		mustCIDR("ff00::/8"),       // multicast
	}
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// NormalizeIP converts IPv4-mapped IPv6 (::ffff:a.b.c.d) to its 4-byte IPv4
// form and returns nil for invalid input. Zone suffixes are rejected earlier.
func NormalizeIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4
	}
	if ip16 := ip.To16(); ip16 != nil {
		return ip16
	}
	return nil
}

// ValidateIP checks one resolved target IP. It returns ("", true) only for a
// public unicast address. metadata_ip is returned for 169.254.169.254 and
// private_ip for loopback/private/link-local/reserved/multicast/etc.
func ValidateIP(ip net.IP) (reason string, ok bool) {
	return ValidateIPWithPolicy(ip, false, false)
}

// ValidateIPWithPolicy applies the default SSRF checks, relaxing only the
// metadata or private-address rejection when a policy explicitly allows it.
// Malformed addresses are never allowed.
func ValidateIPWithPolicy(ip net.IP, allowPrivate, allowMetadata bool) (reason string, ok bool) {
	n := NormalizeIP(ip)
	if n == nil {
		return ReasonInvalidHost, false
	}
	if v4 := n.To4(); v4 != nil {
		if v4.Equal(metadataV4) {
			if allowMetadata {
				return "", true
			}
			return ReasonMetadataIP, false
		}
		for _, nw := range blockedV4 {
			if nw.Contains(v4) {
				if allowPrivate {
					return "", true
				}
				return ReasonPrivateIP, false
			}
		}
		return "", true
	}
	for _, nw := range blockedV6 {
		if nw.Contains(n) {
			if allowPrivate {
				return "", true
			}
			return ReasonPrivateIP, false
		}
	}
	return "", true
}
