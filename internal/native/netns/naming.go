package netns

import (
	"crypto/sha256"
	"encoding/hex"
)

// Config configures the per-worker sandbox network manager.
type Config struct {
	CIDR      string // IPAM IPv4 range, e.g. 10.200.0.0/16
	ProxyPort int    // host egress proxy TCP port (nftables only allows this port)
	// WorkerID scopes the nftables table name and veth interface prefixes so
	// multiple workers on one host never delete or GC each other's state.
	WorkerID string
}

func (c Config) withDefaults() Config {
	if c.CIDR == "" {
		c.CIDR = "10.200.0.0/16"
	}
	if c.ProxyPort == 0 {
		c.ProxyPort = 3128
	}
	if c.WorkerID == "" {
		c.WorkerID = "default"
	}
	return c
}

// tableTag is a short deterministic tag derived from WorkerID. Four bytes
// (8 hex chars) keep nftables table name collisions negligible even with
// hundreds of workers on one host; nftables table names have no IFNAMSIZ
// limit (the 32-char check is our own sanity bound).
func (c Config) tableTag() string {
	h := sha256.Sum256([]byte(c.WorkerID))
	return hex.EncodeToString(h[:4])
}

// linkTag scopes the veth prefixes. Three bytes (6 hex chars) give ~1/16M
// per-pair collision odds while interface names stay within IFNAMSIZ-1 (15):
// "al<6hex>-" (9) + 6-char sandbox suffix = 15.
func (c Config) linkTag() string {
	h := sha256.Sum256([]byte(c.WorkerID))
	return hex.EncodeToString(h[:3])
}

// TableName is the per-worker nftables table (identifier-safe).
func (c Config) TableName() string { return "airlock_" + c.tableTag() }

func (c Config) hostPrefix() string { return "al" + c.linkTag() + "-" }
func (c Config) peerPrefix() string { return "sb" + c.linkTag() + "-" }
