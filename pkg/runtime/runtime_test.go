package runtime

import (
	"encoding/json"
	"testing"
	"time"
)

func TestTypesJSONRoundTrip(t *testing.T) {
	spec := Spec{
		ID: "sb-1", Tenant: "t1", Template: "python", Tier: TierNative,
		Resources: Resources{CPUMilli: 1000, MemoryBytes: 512 << 20, PidsLimit: 128, DiskBytes: 1 << 30},
		Network:   NetworkSpec{Mode: NetworkProxy, AllowHosts: []string{"pypi.org"}, EgressBytes: 1024},
		Env:       map[string]string{"A": "B"},
		Workdir:   "/workspace",
		TTL:       30 * time.Second,
		Labels:    map[string]string{"k": "v"},
	}
	b, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var got Spec
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != spec.ID || got.Resources != spec.Resources || got.Network.Mode != NetworkProxy ||
		got.Network.AllowHosts[0] != "pypi.org" || got.Env["A"] != "B" || got.Workdir != "/workspace" || got.TTL != spec.TTL {
		t.Fatalf("roundtrip mismatch: %+v vs %+v", got, spec)
	}
	for _, v := range []any{
		ExecSpec{Argv: []string{"sh"}, Cwd: "/", Env: map[string]string{"X": "1"}, TTY: true, Rows: 24, Cols: 80, Timeout: time.Second},
		Exit{Reason: ExitOOM, Code: 1, Signal: 9, CPUUsec: 1, PeakMemoryBytes: 2, OOMKilled: true, Truncated: true, Error: "e"},
		Stats{CPUUsec: 1, MemoryCurrent: 2, MemoryPeak: 3, PidsCurrent: 4, PidsPeak: 5, OOMKills: 6},
		FileInfo{Name: "a", Size: 1, Mode: "-rw-r--r--", IsDir: false},
		SandboxInfo{ID: "i", Tenant: "t", Template: "p", Tier: TierGVisor, State: "running"},
	} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%T marshal: %v", v, err)
		}
		if !json.Valid(raw) {
			t.Fatalf("%T invalid json", v)
		}
	}
}

func TestExitReasonConstants(t *testing.T) {
	want := map[ExitReason]string{
		ExitExited: "exited", ExitSignaled: "signaled", ExitTimeout: "timeout",
		ExitOOM: "oom", ExitKilled: "killed", ExitStartError: "start_error", ExitDenied: "denied",
	}
	for r, s := range want {
		if string(r) != s {
			t.Errorf("%v=%q, want %q", r, r, s)
		}
	}
	if TierNative != "native" || NetworkNone != "none" || NetworkProxy != "proxy" {
		t.Error("constant values changed")
	}
}
