// Package lease contains the batched lease renewal and expiry SQL shared by
// the heartbeat handler and the CP reconciler (DESIGN 5.3).
package lease

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// DefaultTTL is the sandbox lease TTL (15s). It must be greater than the 6s
// worker offline threshold.
const DefaultTTL = 15 * time.Second

// Ref is one (sandbox_id, epoch) pair reported by a worker.
type Ref struct {
	SandboxID string
	Epoch     int64
}

// Renew extends all leases owned by workerID whose epoch still matches in one
// batched UPDATE ... RETURNING. Leases missing from the result have been
// deleted or re-fenced (different epoch/worker) and the worker must destroy
// those local sandboxes.
func Renew(ctx context.Context, tx pgx.Tx, workerID string, refs []Ref, ttl time.Duration) ([]string, error) {
	renewed := []string{}
	if len(refs) == 0 {
		return renewed, nil
	}
	ids := make([]string, len(refs))
	epochs := make([]int64, len(refs))
	for i, r := range refs {
		ids[i] = r.SandboxID
		epochs[i] = r.Epoch
	}
	rows, err := tx.Query(ctx, `UPDATE leases
		SET expires_at = now() + ($4 * interval '1 second'), renewed_at = now()
		FROM unnest($1::text[], $2::bigint[]) AS t(sandbox_id, epoch)
		WHERE leases.sandbox_id = t.sandbox_id AND leases.worker_id = $3 AND leases.epoch = t.epoch
		RETURNING leases.sandbox_id`, ids, epochs, workerID, ttl.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, err
		}
		renewed = append(renewed, sid)
	}
	return renewed, rows.Err()
}

// Expired is a lease deleted by Expire.
type Expired struct {
	SandboxID string
	WorkerID  string
	Epoch     int64
}

// Expire deletes all leases whose expires_at is in the past inside tx,
// returning the fenced records. The caller must mark the corresponding
// sandboxes stopped(worker_lost) in the same transaction.
func Expire(ctx context.Context, tx pgx.Tx) ([]Expired, error) {
	rows, err := tx.Query(ctx, `DELETE FROM leases WHERE expires_at < now() RETURNING sandbox_id, worker_id, epoch`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Expired
	for rows.Next() {
		var e Expired
		if err := rows.Scan(&e.SandboxID, &e.WorkerID, &e.Epoch); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
