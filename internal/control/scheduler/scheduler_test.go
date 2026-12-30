package scheduler

import (
	"errors"
	"testing"
	"time"

	"github.com/axliupore/airlock/pkg/runtime"
)

func TestSelectScoresWarmAndFreeCapacity(t *testing.T) {
	now := time.Now()
	res := runtime.Resources{CPUMilli: 1000, MemoryBytes: 512 << 20}
	base := func(id string) Candidate {
		return Candidate{
			WorkerID: id, Endpoint: "http://" + id, State: "online", LastHeartbeat: now.Add(-time.Second),
			Capacity: Capacity{CPUMilli: 4000, MemoryBytes: 8 << 30, MaxSandboxes: 20, Templates: []string{"python"}},
			Warm:     map[string]int{},
		}
	}
	cold := base("cold")
	warm := base("warm")
	warm.Warm["python"] = 1
	warm.Running = 5
	warm.UsedCPU = 3000
	sel, err := Select([]Candidate{cold, warm}, "python", res, now)
	if err != nil {
		t.Fatal(err)
	}
	if sel.WorkerID != "warm" || !sel.HasWarm || sel.Score < 1000 {
		t.Fatalf("warm worker should win: %+v", sel)
	}
	if sel.WarmReady != 1 {
		t.Errorf("warm_ready=%d", sel.WarmReady)
	}
	// Without warm, more normalized free capacity wins.
	a, b := base("a"), base("b")
	a.UsedCPU = 2000
	sel, err = Select([]Candidate{a, b}, "python", res, now)
	if err != nil {
		t.Fatal(err)
	}
	if sel.WorkerID != "b" {
		t.Errorf("expected b with more free capacity, got %+v", sel)
	}
}

func TestSelectFiltersAndNoCapacity(t *testing.T) {
	now := time.Now()
	res := runtime.Resources{CPUMilli: 1000, MemoryBytes: 512 << 20}
	c := Candidate{
		WorkerID: "w1", Endpoint: "e", State: "online", LastHeartbeat: now,
		Capacity: Capacity{CPUMilli: 2000, MemoryBytes: 2 << 30, MaxSandboxes: 4, Templates: []string{"python"}},
	}
	// Offline state.
	off := c
	off.State = "offline"
	if _, err := Select([]Candidate{off}, "python", res, now); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("offline err=%v, want no_capacity", err)
	}
	// Stale heartbeat >6s.
	stale := c
	stale.LastHeartbeat = now.Add(-7 * time.Second)
	if _, err := Select([]Candidate{stale}, "python", res, now); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("stale err=%v, want no_capacity", err)
	}
	// Template not cached.
	other := c
	other.Capacity.Templates = []string{"node"}
	if _, err := Select([]Candidate{other}, "python", res, now); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("template filter err=%v, want no_capacity", err)
	}
	// Not enough cpu/mem/count.
	full := c
	full.UsedCPU = 1500
	if _, err := Select([]Candidate{full}, "python", res, now); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("cpu err=%v, want no_capacity", err)
	}
	full = c
	full.Running = 4
	if _, err := Select([]Candidate{full}, "python", res, now); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("count err=%v, want no_capacity", err)
	}
	// Capacity fit exactly.
	fit := c
	fit.Capacity.CPUMilli = 1000
	fit.Capacity.MemoryBytes = 512 << 20
	fit.Capacity.MaxSandboxes = 1
	sel, err := Select([]Candidate{fit}, "python", res, now)
	if err != nil || sel.WorkerID != "w1" {
		t.Fatalf("exact fit sel=%+v err=%v", sel, err)
	}
	// Ties break deterministically by worker id.
	a, b := c, c
	a.WorkerID, b.WorkerID = "a", "b"
	sel, _ = Select([]Candidate{b, a}, "python", res, now)
	if sel.WorkerID != "a" {
		t.Errorf("tie break got %s want a", sel.WorkerID)
	}
}
