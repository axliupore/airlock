// Package reconcile implements the CP reconcile loop (every 5s by default)
// and documents the worker 2s loop (implemented by worker.Agent.Run).
package reconcile

import (
	"context"
	"log/slog"
	"time"

	"github.com/axliupore/airlock/internal/control/service"
	"github.com/axliupore/airlock/internal/obs"
)

// DefaultInterval is the CP reconcile cadence (DESIGN 5.3).
const DefaultInterval = 5 * time.Second

// WorkerInterval is the worker reconcile/heartbeat cadence.
const WorkerInterval = 2 * time.Second

// Reaper is the CP maintenance operation (offline workers, creating timeout,
// expired leases/TTL, stale reservations/idempotency keys).
type Reaper interface {
	Reap(ctx context.Context) (service.ReapReport, error)
}

// Loop runs Reap on a ticker until ctx is canceled.
type Loop struct {
	Reaper   Reaper
	Interval time.Duration
	Logger   *slog.Logger
	Metrics  *obs.Registry
}

// Run blocks until ctx is done.
func (l *Loop) Run(ctx context.Context) {
	interval := l.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rctx, cancel := context.WithTimeout(ctx, interval)
			rep, err := l.Reaper.Reap(rctx)
			cancel()
			if err != nil {
				if l.Logger != nil {
					l.Logger.Error("reconcile_failed", "error", err.Error())
				}
				continue
			}
			if l.Metrics != nil {
				l.Metrics.Add("airlock_gc_actions_total", "GC actions", obs.Labels{"kind": "cp_reconcile"}, 1)
			}
			if l.Logger != nil {
				l.Logger.Info("reconcile",
					"workers_offline", rep.WorkersOffline,
					"creating_timed_out", len(rep.CreatingTimedOut),
					"leases_expired", len(rep.LeasesExpired),
					"ttl_destroyed", len(rep.TTLDestroyed),
					"reservations_reaped", rep.ReservationsReaped,
					"idempotency_expired", rep.IdempotencyExpired)
			}
		}
	}
}
