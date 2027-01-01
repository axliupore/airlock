package netns

import (
	"strings"
	"testing"
)

func TestPerWorkerNamingIsolated(t *testing.T) {
	a := Config{WorkerID: "worker-a", CIDR: "10.200.0.0/16", ProxyPort: 3128}.withDefaults()
	b := Config{WorkerID: "worker-b", CIDR: "10.201.0.0/16", ProxyPort: 3128}.withDefaults()
	if a.TableName() == b.TableName() {
		t.Fatalf("workers share nftables table %q", a.TableName())
	}
	if a.hostPrefix() == b.hostPrefix() || a.peerPrefix() == b.peerPrefix() {
		t.Fatalf("workers share interface prefixes: %q/%q vs %q/%q", a.hostPrefix(), a.peerPrefix(), b.hostPrefix(), b.peerPrefix())
	}
	for _, p := range []string{a.hostPrefix(), a.peerPrefix(), b.hostPrefix(), b.peerPrefix()} {
		// 6-char sandbox suffix must still fit in IFNAMSIZ-1 (15).
		if len(p)+6 > 15 {
			t.Errorf("prefix %q too long for interface name", p)
		}
	}
	tbl := a.TableName()
	if strings.ContainsAny(tbl, " \t\n\"'") || len(tbl) > 32 {
		t.Errorf("unsafe nftables table name %q", tbl)
	}
	if !strings.HasPrefix(tbl, "airlock_") {
		t.Errorf("table name %q missing airlock_ prefix", tbl)
	}
	// A spread of distinct worker IDs must yield distinct table names and
	// link prefixes (guards against tag truncation collisions).
	ids := []string{"default", "worker-a", "worker-b", "w-1", "w-2", "prod-01", "prod-02", "边缘worker", strings.Repeat("long-", 10) + "worker"}
	for i := 0; i < len(ids); i++ {
		ci := Config{WorkerID: ids[i]}.withDefaults()
		if ci.TableName() != "airlock_"+ci.tableTag() || ci.tableTag() == "" || ci.linkTag() == "" {
			t.Errorf("worker %q: bad tags table=%q link=%q", ids[i], ci.tableTag(), ci.linkTag())
		}
		for j := i + 1; j < len(ids); j++ {
			cj := Config{WorkerID: ids[j]}.withDefaults()
			if ci.TableName() == cj.TableName() {
				t.Errorf("workers %q and %q share nftables table %q", ids[i], ids[j], ci.TableName())
			}
			if ci.hostPrefix() == cj.hostPrefix() || ci.peerPrefix() == cj.peerPrefix() {
				t.Errorf("workers %q and %q share interface prefixes", ids[i], ids[j])
			}
		}
	}
	defaults := Config{}.withDefaults()
	if defaults.WorkerID != "default" || defaults.CIDR == "" || defaults.ProxyPort == 0 {
		t.Errorf("unexpected defaults: %+v", defaults)
	}
}
