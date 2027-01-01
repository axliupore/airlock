package egress

import (
	"testing"

	pegress "github.com/axliupore/airlock/internal/egress"
)

func basePolicy() pegress.Policy {
	return pegress.Policy{
		AllowHosts:   []string{"pypi.org"},
		AllowedPorts: []int{80, 443},
		MaxConns:     16,
	}
}

func TestApplyPolicyDocDenySemantics(t *testing.T) {
	// No egress block: built-in defaults stay.
	pol, capBytes, err := applyPolicyDoc(basePolicy(), []byte(`{"defaults":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.AllowHosts) != 1 || pol.AllowHosts[0] != "pypi.org" || capBytes != 0 {
		t.Fatalf("defaults changed without egress block: %+v cap=%d", pol, capBytes)
	}

	// default=deny with omitted allow_hosts denies every host (no fallback to pypi).
	pol, _, err = applyPolicyDoc(basePolicy(), []byte(`{"egress":{"default":"deny"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.AllowHosts) != 0 {
		t.Fatalf("default=deny without allow_hosts must deny all, got %v", pol.AllowHosts)
	}
	if pegress.HostAllowed("pypi.org", pol.AllowHosts) {
		t.Error("pypi must not be implicitly allowed")
	}

	// Explicit empty list also denies all.
	pol, _, err = applyPolicyDoc(basePolicy(), []byte(`{"egress":{"default":"deny","allow_hosts":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.AllowHosts) != 0 {
		t.Fatalf("explicit empty allow_hosts must deny all, got %v", pol.AllowHosts)
	}

	// Explicit list is honoured exactly.
	pol, _, err = applyPolicyDoc(basePolicy(), []byte(`{"egress":{"default":"deny","allow_hosts":["a.test"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.AllowHosts) != 1 || pol.AllowHosts[0] != "a.test" {
		t.Fatalf("explicit allow_hosts not applied: %v", pol.AllowHosts)
	}
	if pegress.HostAllowed("pypi.org", pol.AllowHosts) {
		t.Error("old default host still allowed after explicit list")
	}

	// default=allow disables the host allowlist.
	pol, _, err = applyPolicyDoc(basePolicy(), []byte(`{"egress":{"default":"allow"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !pol.AllowAllHosts || len(pol.AllowHosts) != 0 {
		t.Fatalf("default=allow should disable host allowlist: %+v", pol)
	}
}

func TestApplyPolicyDocFields(t *testing.T) {
	raw := []byte(`{"egress":{"default":"deny","allow_hosts":["a.test"],"allowed_ports":[443],"max_conns":4,"deny_private_ip":false,"deny_metadata_ip":false,"max_bytes_per_day":12345}}`)
	pol, capBytes, err := applyPolicyDoc(basePolicy(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if capBytes != 12345 {
		t.Errorf("policy byte cap=%d want 12345", capBytes)
	}
	if len(pol.AllowedPorts) != 1 || pol.AllowedPorts[0] != 443 || pol.MaxConns != 4 {
		t.Errorf("ports/max_conns not applied: %+v", pol)
	}
	if !pol.AllowPrivateIPs || !pol.AllowMetadataIPs {
		t.Errorf("deny_*_ip=false not applied: %+v", pol)
	}
	// Defaults keep SSRF denials on.
	pol, _, err = applyPolicyDoc(basePolicy(), []byte(`{"egress":{"default":"deny","allow_hosts":["a.test"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if pol.AllowPrivateIPs || pol.AllowMetadataIPs {
		t.Errorf("SSRF denials must stay enabled by default: %+v", pol)
	}
}

func TestApplyPolicyDocInvalidJSON(t *testing.T) {
	if _, _, err := applyPolicyDoc(basePolicy(), []byte(`{not json`)); err == nil {
		t.Error("invalid stored policy must fail closed")
	}
}
