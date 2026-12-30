// Package scheduler implements worker filtering and scoring (DESIGN 5.2):
//
//	score = 1000*has_warm_ready + 100*normalized_free_capacity - running*5
package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/pkg/runtime"
)

// ErrNoCapacity is returned when no online worker fits the sandbox.
var ErrNoCapacity = errors.New("no_capacity")

// OfflineThreshold stops scheduling workers whose heartbeat is older than 6s.
// It must stay smaller than the 15s lease TTL.
const OfflineThreshold = 6 * time.Second

// Capacity is the worker-declared capacity JSON.
type Capacity struct {
	CPUMilli     int64    `json:"cpu_milli"`
	MemoryBytes  int64    `json:"memory_bytes"`
	MaxSandboxes int64    `json:"max_sandboxes"`
	Templates    []string `json:"templates,omitempty"`
}

func (c Capacity) HasTemplate(name string) bool {
	if len(c.Templates) == 0 {
		return true
	}
	for _, t := range c.Templates {
		if t == name {
			return true
		}
	}
	return false
}

// Candidate is one schedulable worker with current usage.
type Candidate struct {
	WorkerID      string
	Endpoint      string
	State         string
	LastHeartbeat time.Time
	Capacity      Capacity
	Warm          map[string]int
	Running       int
	UsedCPU       int64
	UsedMemory    int64
}

// Selection is the chosen worker and its score.
type Selection struct {
	WorkerID       string  `json:"worker_id"`
	Endpoint       string  `json:"endpoint"`
	Score          float64 `json:"score"`
	HasWarm        bool    `json:"has_warm"`
	WarmReady      int     `json:"warm_ready"`
	NormalizedFree float64 `json:"normalized_free"`
}

// Select filters and scores candidates. Ties are broken deterministically by
// worker id.
func Select(candidates []Candidate, template string, res runtime.Resources, now time.Time) (Selection, error) {
	return SelectBatch(candidates, template, res, 1, now)
}

// SelectBatch selects a worker that can fit count instances of res at once
// (used by snapshot fork).
func SelectBatch(candidates []Candidate, template string, res runtime.Resources, count int, now time.Time) (Selection, error) {
	if count < 1 {
		count = 1
	}
	var best Selection
	found := false
	for _, c := range candidates {
		if c.State != "online" || c.LastHeartbeat.IsZero() || now.Sub(c.LastHeartbeat) > OfflineThreshold {
			continue
		}
		if c.Capacity.CPUMilli <= 0 || c.Capacity.MemoryBytes <= 0 || c.Capacity.MaxSandboxes <= 0 {
			continue
		}
		if !c.Capacity.HasTemplate(template) {
			continue
		}
		freeCPU := c.Capacity.CPUMilli - c.UsedCPU
		freeMem := c.Capacity.MemoryBytes - c.UsedMemory
		freeCount := c.Capacity.MaxSandboxes - int64(c.Running)
		if freeCPU < res.CPUMilli*int64(count) || freeMem < res.MemoryBytes*int64(count) || freeCount < int64(count) {
			continue
		}
		normCPU := float64(freeCPU) / float64(c.Capacity.CPUMilli)
		normMem := float64(freeMem) / float64(c.Capacity.MemoryBytes)
		normCount := float64(freeCount) / float64(c.Capacity.MaxSandboxes)
		norm := minFloat(normCPU, minFloat(normMem, normCount))
		if norm < 0 {
			norm = 0
		}
		if norm > 1 {
			norm = 1
		}
		warmReady := c.Warm[template]
		hasWarm := warmReady > 0
		score := 0.0
		if hasWarm {
			score += 1000
		}
		score += 100 * norm
		score -= float64(c.Running) * 5
		if !found || score > best.Score || (score == best.Score && c.WorkerID < best.WorkerID) {
			best = Selection{WorkerID: c.WorkerID, Endpoint: c.Endpoint, Score: score, HasWarm: hasWarm, WarmReady: warmReady, NormalizedFree: norm}
			found = true
		}
	}
	if !found {
		return Selection{}, ErrNoCapacity
	}
	return best, nil
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// SelectFromDB locks online workers FOR UPDATE inside the caller's placement
// transaction, computes current active usage from sandboxes, and selects the
// best candidate.
func SelectFromDB(ctx context.Context, q store.DBTX, template string, res runtime.Resources, now time.Time) (Selection, error) {
	return selectFromDB(ctx, q, template, res, 1, now)
}

// SelectBatchFromDB is SelectFromDB for a batch of count instances on one worker.
func SelectBatchFromDB(ctx context.Context, q store.DBTX, template string, res runtime.Resources, count int, now time.Time) (Selection, error) {
	return selectFromDB(ctx, q, template, res, count, now)
}

func selectFromDB(ctx context.Context, q store.DBTX, template string, res runtime.Resources, count int, now time.Time) (Selection, error) {
	rows, err := q.Query(ctx, `SELECT id, endpoint, state, COALESCE(last_heartbeat, 'epoch'::timestamptz), capacity, warm
		FROM workers WHERE state='online' ORDER BY id FOR UPDATE`)
	if err != nil {
		return Selection{}, err
	}
	var cands []Candidate
	for rows.Next() {
		var c Candidate
		var capRaw, warmRaw []byte
		if err := rows.Scan(&c.WorkerID, &c.Endpoint, &c.State, &c.LastHeartbeat, &capRaw, &warmRaw); err != nil {
			rows.Close()
			return Selection{}, err
		}
		if err := json.Unmarshal(capRaw, &c.Capacity); err != nil {
			continue
		}
		c.Warm = map[string]int{}
		_ = json.Unmarshal(warmRaw, &c.Warm)
		cands = append(cands, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return Selection{}, err
	}
	rows.Close()
	for i := range cands {
		var cnt int64
		var cpuSum, memSum *int64
		err := q.QueryRow(ctx, `SELECT count(*),
			COALESCE(SUM(COALESCE((spec->'resources'->>'cpu_milli')::bigint,0)),0),
			COALESCE(SUM(COALESCE((spec->'resources'->>'memory_bytes')::bigint,0)),0)
			FROM sandboxes WHERE worker_id=$1 AND state IN ('creating','ready','running')`, cands[i].WorkerID).
			Scan(&cnt, &cpuSum, &memSum)
		if err != nil {
			return Selection{}, fmt.Errorf("scheduler: usage for %s: %w", cands[i].WorkerID, err)
		}
		cands[i].Running = int(cnt)
		if cpuSum != nil {
			cands[i].UsedCPU = *cpuSum
		}
		if memSum != nil {
			cands[i].UsedMemory = *memSum
		}
	}
	return SelectBatch(cands, template, res, count, now)
}
