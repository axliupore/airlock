package worker

import (
	"net"
	"testing"
)

func TestWithDefaultsDerivesPerWorkerNetworkCIDR(t *testing.T) {
	a := Config{WorkerName: "worker-a"}.WithDefaults()
	b := Config{WorkerName: "worker-b"}.WithDefaults()
	for label, cidr := range map[string]string{"worker-a": a.NetworkCIDR, "worker-b": b.NetworkCIDR} {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("%s CIDR %q: %v", label, cidr, err)
		}
		if !ip.IsPrivate() || !ip.To4().Equal(ip) {
			t.Errorf("%s CIDR %q is not a private IPv4 range", label, cidr)
		}
		ones, bits := n.Mask.Size()
		if ones != 16 || bits != 32 {
			t.Errorf("%s CIDR %q is not /16", label, cidr)
		}
	}
	if a.NetworkCIDR == b.NetworkCIDR {
		t.Fatalf("different workers derived the same CIDR %q", a.NetworkCIDR)
	}
	if a.NetworkCIDR != (Config{WorkerName: "worker-a"}).WithDefaults().NetworkCIDR {
		t.Error("derived CIDR is not deterministic")
	}
	explicit := Config{WorkerName: "worker-a", NetworkCIDR: "10.250.0.0/24"}.WithDefaults()
	if explicit.NetworkCIDR != "10.250.0.0/24" {
		t.Errorf("explicit CIDR was overwritten: %q", explicit.NetworkCIDR)
	}
	if a.DisableLandlock || a.AllowDegradedMounts {
		t.Error("secure defaults changed: Landlock must be enabled and mounts fail-closed")
	}
}
