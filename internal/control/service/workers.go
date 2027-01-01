package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/lease"
	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/pkg/runtime"
	"github.com/jackc/pgx/v5"
)

// validateWorkerEndpoint enforces a strict base URL: http(s), a host, no
// userinfo/query/fragment, and no path beyond "/". Worker endpoints are used
// as CP RPC targets, so arbitrary URLs must be rejected at registration.
func validateWorkerEndpoint(raw string) (string, error) {
	if raw == "" || len(raw) > 2048 {
		return "", errors.New("worker endpoint is empty or too long")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return "", errors.New("worker endpoint contains whitespace/control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("worker endpoint is not a valid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("worker endpoint scheme must be http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("worker endpoint must include a host")
	}
	if u.User != nil {
		return "", errors.New("worker endpoint must not include userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("worker endpoint must not include a query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("worker endpoint must not include a path")
	}
	return strings.TrimRight(raw, "/"), nil
}

func hashEnrollmentSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// RegisterWorker handles POST /internal/workers/register (bootstrap auth is
// performed by the API layer using the shared worker_token). Re-registering an
// existing worker ID requires that worker's enrollment secret so a holder of
// the shared bootstrap token cannot hijack another worker's ID and redirect
// CP->worker traffic.
func (s *Service) RegisterWorker(ctx context.Context, req execsvc.RegisterRequest) (execsvc.RegisterResponse, error) {
	if strings.TrimSpace(req.ID) == "" || strings.TrimSpace(req.Endpoint) == "" {
		return execsvc.RegisterResponse{}, errBadRequest("invalid_request", "worker id and endpoint are required")
	}
	if len(req.ID) > 128 {
		return execsvc.RegisterResponse{}, errBadRequest("invalid_request", "worker id is too long")
	}
	endpoint, err := validateWorkerEndpoint(req.Endpoint)
	if err != nil {
		return execsvc.RegisterResponse{}, errBadRequest("invalid_worker_endpoint", err.Error())
	}
	req.Endpoint = endpoint
	if len(req.Capacity) == 0 {
		req.Capacity = json.RawMessage(`{}`)
	}
	worker := store.Worker{ID: req.ID, Endpoint: req.Endpoint, Version: req.Version, Capacity: req.Capacity}
	existingHash, herr := s.Store.WorkerEnrollmentHash(ctx, req.ID)
	var newSecret, secretHash string
	switch {
	case errors.Is(herr, store.ErrNotFound):
		newSecret = randomID("wsec_", 32)
		secretHash = hashEnrollmentSecret(newSecret)
		if err := s.Store.CreateWorker(ctx, worker, secretHash); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return execsvc.RegisterResponse{}, errForbidden("worker_enrollment_required", "worker id was registered concurrently; retry with its enrollment secret")
			}
			return execsvc.RegisterResponse{}, err
		}
	case herr != nil:
		return execsvc.RegisterResponse{}, herr
	case existingHash == "":
		// Legacy worker row created before enrollment binding existed: bind a
		// secret now and return it once so the worker can persist it.
		newSecret = randomID("wsec_", 32)
		secretHash = hashEnrollmentSecret(newSecret)
		if _, err := s.Store.RegisterWorker(ctx, worker); err != nil {
			return execsvc.RegisterResponse{}, err
		}
		if err := s.Store.SetWorkerEnrollmentHash(ctx, req.ID, secretHash); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return execsvc.RegisterResponse{}, errForbidden("worker_enrollment_required", "worker id was registered concurrently; retry with its enrollment secret")
			}
			return execsvc.RegisterResponse{}, err
		}
	default:
		if req.Secret == "" {
			return execsvc.RegisterResponse{}, errForbidden("worker_enrollment_required", "worker enrollment secret is required to re-register an existing worker id")
		}
		got := hashEnrollmentSecret(req.Secret)
		if subtle.ConstantTimeCompare([]byte(got), []byte(existingHash)) != 1 {
			return execsvc.RegisterResponse{}, errForbidden("worker_enrollment_mismatch", "worker enrollment secret does not match")
		}
		if _, err := s.Store.RegisterWorker(ctx, worker); err != nil {
			return execsvc.RegisterResponse{}, err
		}
	}
	tok, exp, err := s.IssueWorkerToken(req.ID)
	if err != nil {
		return execsvc.RegisterResponse{}, err
	}
	_ = store.InsertAudit(ctx, s.Store.Pool, "", "", "worker_registered", "worker:"+req.ID, map[string]any{"endpoint": req.Endpoint, "version": req.Version})
	return execsvc.RegisterResponse{
		WorkerID: req.ID, InternalToken: tok, ExpiresAt: exp, PublicKey: s.PublicKeyBase64(),
		EnrollmentSecret: newSecret,
	}, nil
}

// Heartbeat handles POST /internal/workers/{id}/heartbeat.
func (s *Service) Heartbeat(ctx context.Context, workerID string, req execsvc.HeartbeatRequest) (execsvc.HeartbeatResponse, error) {
	usage, _ := json.Marshal(req.Usage)
	if len(req.Usage) > 0 {
		usage = req.Usage
	}
	warm, _ := json.Marshal(req.Warm)
	ids := make([]string, 0, len(req.SandboxIDsWithEpoch))
	for id := range req.SandboxIDsWithEpoch {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	refs := make([]store.LeaseRef, 0, len(ids))
	for _, id := range ids {
		refs = append(refs, store.LeaseRef{SandboxID: id, Epoch: req.SandboxIDsWithEpoch[id]})
	}
	renewed, err := s.Store.Heartbeat(ctx, workerID, usage, warm, refs, s.Config.LeaseTTL)
	if errors.Is(err, store.ErrNotFound) {
		return execsvc.HeartbeatResponse{}, errNotFound("worker_not_found", "worker not registered")
	}
	if err != nil {
		return execsvc.HeartbeatResponse{}, err
	}
	return execsvc.HeartbeatResponse{RenewedSandboxIDs: renewed}, nil
}

// ReconcileWorker handles POST /internal/workers/{id}/reconcile: report
// actual local state, receive desired set / deletes / creates, and mark
// reported create failures as failed (releasing quota via state).
func (s *Service) ReconcileWorker(ctx context.Context, workerID string, req execsvc.ReconcileRequest) (execsvc.ReconcileResponse, error) {
	if _, err := s.Store.GetWorker(ctx, workerID); errors.Is(err, store.ErrNotFound) {
		return execsvc.ReconcileResponse{}, errNotFound("worker_not_found", "worker not registered")
	} else if err != nil {
		return execsvc.ReconcileResponse{}, err
	}
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return execsvc.ReconcileResponse{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	type row struct {
		id             string
		state          string
		epoch          int64
		spec           []byte
		snapshotDigest string
	}
	rowsMap := map[string]*row{}
	rows, err := tx.Query(ctx, `SELECT s.id, s.state, COALESCE(l.epoch,0), s.spec, COALESCE(sn.digest,'')
		FROM sandboxes s
		LEFT JOIN leases l ON l.sandbox_id = s.id AND l.worker_id = s.worker_id
		LEFT JOIN snapshots sn ON sn.id = s.snapshot_id
		WHERE s.worker_id=$1 AND s.state IN ('creating','ready','running','stopping')`, workerID)
	if err != nil {
		return execsvc.ReconcileResponse{}, err
	}
	for rows.Next() {
		r := &row{}
		if err := rows.Scan(&r.id, &r.state, &r.epoch, &r.spec, &r.snapshotDigest); err != nil {
			rows.Close()
			return execsvc.ReconcileResponse{}, err
		}
		rowsMap[r.id] = r
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return execsvc.ReconcileResponse{}, err
	}
	rows.Close()

	// Apply reported create failures for matching creating sandboxes.
	for _, f := range req.Failed {
		r, ok := rowsMap[f.SandboxID]
		if !ok || r.state != "creating" || r.epoch == 0 || r.epoch != f.Epoch {
			continue
		}
		tag, err := tx.Exec(ctx, `UPDATE sandboxes SET state='failed', exit_reason='create_failed', updated_at=now()
			WHERE id=$1 AND state='creating'`, r.id)
		if err != nil {
			return execsvc.ReconcileResponse{}, err
		}
		if tag.RowsAffected() > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM leases WHERE sandbox_id=$1 AND epoch=$2`, r.id, r.epoch); err != nil {
				return execsvc.ReconcileResponse{}, err
			}
			var tenantID string
			_ = tx.QueryRow(ctx, `SELECT tenant_id FROM sandboxes WHERE id=$1`, r.id).Scan(&tenantID)
			_ = store.InsertAudit(ctx, tx, tenantID, r.id, "sandbox_create_failed", "worker:"+workerID, map[string]any{"error": f.Error, "phase": "reconcile"})
		}
		delete(rowsMap, r.id)
	}

	// Self-heal creating sandboxes observed running on the worker (e.g. CP
	// crashed after the worker created the sandbox but before it committed
	// ready). Also mark creating sandboxes the worker reports as failed.
	for id, r := range rowsMap {
		actual, ok := req.Sandboxes[id]
		if r.state == "stopping" && !ok {
			// The worker no longer has the sandbox: finalize the delete and
			// release its lease so it cannot strand in stopping forever.
			var tenantID string
			err := tx.QueryRow(ctx, `UPDATE sandboxes SET state='stopped',
				exit_reason = CASE WHEN COALESCE(exit_reason,'')='' THEN 'reconcile_stopping' ELSE exit_reason END,
				destroyed_at = COALESCE(destroyed_at, now()), updated_at = now()
				WHERE id=$1 AND state='stopping' RETURNING tenant_id`, id).Scan(&tenantID)
			if err == nil {
				if _, derr := tx.Exec(ctx, `DELETE FROM leases WHERE sandbox_id=$1`, id); derr != nil {
					return execsvc.ReconcileResponse{}, derr
				}
				_ = store.InsertAudit(ctx, tx, tenantID, id, "sandbox_destroyed", "reconcile", map[string]any{"reason": "reconcile_stopping"})
				delete(rowsMap, id)
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return execsvc.ReconcileResponse{}, err
			}
			continue
		}
		if !ok || r.epoch == 0 || actual.Epoch != r.epoch {
			continue
		}
		if r.state == "creating" && (actual.State == "running" || actual.State == "ready") {
			var tenantID string
			err := tx.QueryRow(ctx, `UPDATE sandboxes SET state='ready', updated_at=now()
				WHERE id=$1 AND state='creating' RETURNING tenant_id`, id).Scan(&tenantID)
			if err == nil {
				r.state = "ready"
				_ = store.InsertAudit(ctx, tx, tenantID, id, "sandbox_created", "reconcile", map[string]any{"recovered": true})
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return execsvc.ReconcileResponse{}, err
			}
		} else if r.state == "creating" && actual.State == "failed" {
			var tenantID string
			err := tx.QueryRow(ctx, `UPDATE sandboxes SET state='failed', exit_reason='create_failed', updated_at=now()
				WHERE id=$1 AND state='creating' RETURNING tenant_id`, id).Scan(&tenantID)
			if err == nil {
				_, _ = tx.Exec(ctx, `DELETE FROM leases WHERE sandbox_id=$1 AND epoch=$2`, id, r.epoch)
				_ = store.InsertAudit(ctx, tx, tenantID, id, "sandbox_create_failed", "reconcile", map[string]any{"error": "worker reported failed"})
				delete(rowsMap, id)
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return execsvc.ReconcileResponse{}, err
			}
		}
	}

	resp := execsvc.ReconcileResponse{Desired: map[string]int64{}}
	for id, r := range rowsMap {
		if r.state == "stopping" {
			continue // CP wants it deleted; leave out of desired so worker destroys locally
		}
		if r.epoch == 0 {
			continue
		}
		resp.Desired[id] = r.epoch
		actual, exists := req.Sandboxes[id]
		if r.state == "creating" && (!exists || actual.Epoch != r.epoch) {
			var spec runtime.Spec
			if err := json.Unmarshal(r.spec, &spec); err == nil {
				resp.Create = append(resp.Create, execsvc.ReconcileCreate{SandboxID: id, Epoch: r.epoch, Spec: spec, SnapshotDigest: r.snapshotDigest})
			}
		}
	}
	for id, actual := range req.Sandboxes {
		if want, ok := resp.Desired[id]; !ok || want != actual.Epoch {
			resp.Delete = append(resp.Delete, id)
		}
	}
	sort.Strings(resp.Delete)
	sort.Slice(resp.Create, func(i, j int) bool { return resp.Create[i].SandboxID < resp.Create[j].SandboxID })
	if len(req.CachedLayers) > 0 {
		keep := map[string]bool{}
		krows, kerr := tx.Query(ctx, `SELECT DISTINCT digest FROM snapshots
			WHERE digest IS NOT NULL AND digest <> '' AND (state='active' OR (state='deleting' AND refcount > 0))`)
		if kerr != nil {
			return execsvc.ReconcileResponse{}, kerr
		}
		for krows.Next() {
			var d string
			if err := krows.Scan(&d); err != nil {
				krows.Close()
				return execsvc.ReconcileResponse{}, err
			}
			keep[d] = true
		}
		krows.Close()
		for _, d := range req.CachedLayers {
			if !keep[d] {
				resp.DeleteLayers = append(resp.DeleteLayers, d)
			}
		}
		sort.Strings(resp.DeleteLayers)
	}
	if err := tx.Commit(ctx); err != nil {
		return execsvc.ReconcileResponse{}, err
	}
	return resp, nil
}

// RecordExec handles POST /internal/execs: insert the execs row, bump
// usage_daily and append an audit event in one transaction.
func (s *Service) RecordExec(ctx context.Context, workerID string, rec execsvc.ExecRecord) error {
	if rec.ID == "" || rec.SandboxID == "" || rec.TenantID == "" {
		return errBadRequest("invalid_request", "id, sandbox_id and tenant_id are required")
	}
	if rec.StartedAt.IsZero() {
		rec.StartedAt = s.now()
	}
	if rec.EndedAt.IsZero() {
		rec.EndedAt = s.now()
	}
	preview := rec.CmdPreview
	if len(preview) > 512 {
		preview = preview[:512]
	}
	usage := map[string]any{
		"cpu_usec":          rec.Exit.CPUUsec,
		"maxrss_bytes":      rec.Exit.PeakMemoryBytes,
		"oom_killed":        rec.Exit.OOMKilled,
		"truncated":         rec.Exit.Truncated,
		"peak_memory_bytes": rec.Exit.PeakMemoryBytes,
	}
	usageJSON, _ := json.Marshal(usage)
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var sbTenant, sbWorker string
	err = tx.QueryRow(ctx, `SELECT tenant_id, COALESCE(worker_id,'') FROM sandboxes WHERE id=$1`, rec.SandboxID).Scan(&sbTenant, &sbWorker)
	if errors.Is(err, pgx.ErrNoRows) {
		return errForbidden("sandbox_forbidden", "sandbox does not belong to this worker")
	}
	if err != nil {
		return err
	}
	if sbTenant != rec.TenantID || sbWorker != workerID {
		return errForbidden("sandbox_forbidden", "sandbox does not belong to this worker or tenant")
	}
	tag, err := tx.Exec(ctx, `INSERT INTO execs (id, sandbox_id, tenant_id, cmd_preview, cmd_hash, tty, decision_id,
		started_at, ended_at, exit_code, exit_reason, usage)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
		ON CONFLICT (id) DO NOTHING`,
		rec.ID, rec.SandboxID, rec.TenantID, preview, rec.CmdHash, rec.TTY, rec.DecisionID,
		rec.StartedAt, rec.EndedAt, rec.Exit.Code, string(rec.Exit.Reason), usageJSON)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 1 {
		return fmt.Errorf("unexpected exec insert row count %d", tag.RowsAffected())
	}
	if tag.RowsAffected() == 1 {
		day := rec.StartedAt.UTC().Format("2006-01-02")
		if _, err := tx.Exec(ctx, `INSERT INTO usage_daily (tenant_id, day, exec_count) VALUES ($1,$2::date,1)
			ON CONFLICT (tenant_id, day) DO UPDATE SET exec_count = usage_daily.exec_count + 1`, rec.TenantID, day); err != nil {
			return err
		}
		if err := store.InsertAudit(ctx, tx, rec.TenantID, rec.SandboxID, "exec_completed", "worker:"+workerID, map[string]any{
			"exec_id": rec.ID, "reason": rec.Exit.Reason, "exit_code": rec.Exit.Code, "decision_id": rec.DecisionID,
		}); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.Metrics.Inc("airlock_exec_total", "Execs by reason", obsLabels("reason", string(rec.Exit.Reason)))
	s.Metrics.Add("airlock_exec_cpu_usec_total", "Exec CPU usec", nil, float64(rec.Exit.CPUUsec))
	return nil
}

// Reap runs time-based maintenance and is safe to call from the reconcile
// loop: offline workers, creating timeouts, expired leases, TTL sandboxes,
// expired reservations and stale pending idempotency keys.
type ReapReport struct {
	WorkersOffline     int64    `json:"workers_offline"`
	CreatingTimedOut   []string `json:"creating_timed_out,omitempty"`
	LeasesExpired      []string `json:"leases_expired,omitempty"`
	TTLDestroyed       []string `json:"ttl_destroyed,omitempty"`
	ReservationsReaped int64    `json:"reservations_reaped"`
	IdempotencyExpired int64    `json:"idempotency_expired"`
	ApprovalsExpired   int64    `json:"approvals_expired"`
	SnapshotsDeleted   int64    `json:"snapshots_deleted"`
}

func (s *Service) Reap(ctx context.Context) (ReapReport, error) {
	var rep ReapReport
	now := s.now()
	off, err := s.Store.MarkOfflineWorkers(ctx, s.Config.OfflineAfter)
	if err != nil {
		return rep, err
	}
	rep.WorkersOffline = off

	// creating > CreatingTimeout -> failed, release lease (quota state-based).
	{
		tx, err := s.Store.Pool.Begin(ctx)
		if err != nil {
			return rep, err
		}
		rows, err := tx.Query(ctx, `UPDATE sandboxes SET state='failed', exit_reason='create_timeout', updated_at=now()
			WHERE state='creating' AND created_at < now() - ($1 * interval '1 second')
			RETURNING id, tenant_id`, s.Config.CreatingTimeout.Seconds())
		if err != nil {
			_ = tx.Rollback(ctx)
			return rep, err
		}
		type timedOut struct{ id, tenant string }
		var out []timedOut
		for rows.Next() {
			var t timedOut
			if err := rows.Scan(&t.id, &t.tenant); err != nil {
				rows.Close()
				_ = tx.Rollback(ctx)
				return rep, err
			}
			out = append(out, t)
		}
		rows.Close()
		for _, t := range out {
			if _, err := tx.Exec(ctx, `DELETE FROM leases WHERE sandbox_id=$1`, t.id); err != nil {
				_ = tx.Rollback(ctx)
				return rep, err
			}
			_ = store.InsertAudit(ctx, tx, t.tenant, t.id, "sandbox_failed", "reconcile", map[string]any{"reason": "create_timeout"})
			rep.CreatingTimedOut = append(rep.CreatingTimedOut, t.id)
		}
		if err := tx.Commit(ctx); err != nil {
			return rep, err
		}
	}

	// Expired leases -> delete lease, mark sandbox stopped(worker_lost), release quota.
	{
		tx, err := s.Store.Pool.Begin(ctx)
		if err != nil {
			return rep, err
		}
		exps, err := lease.Expire(ctx, tx)
		if err != nil {
			_ = tx.Rollback(ctx)
			return rep, err
		}
		for _, e := range exps {
			var tenantID string
			err := tx.QueryRow(ctx, `UPDATE sandboxes SET state='stopped', exit_reason='worker_lost',
				destroyed_at=COALESCE(destroyed_at, now()), updated_at=now()
				WHERE id=$1 AND state IN ('creating','ready','running','stopping')
				RETURNING tenant_id`, e.SandboxID).Scan(&tenantID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				_ = tx.Rollback(ctx)
				return rep, err
			}
			if err == nil {
				_ = store.InsertAudit(ctx, tx, tenantID, e.SandboxID, "worker_lost", "reconcile", map[string]any{"worker_id": e.WorkerID, "epoch": e.Epoch})
			}
			rep.LeasesExpired = append(rep.LeasesExpired, e.SandboxID)
		}
		if err := tx.Commit(ctx); err != nil {
			return rep, err
		}
	}

	// TTL-expired sandboxes -> destroy via worker (force on failure so lease
	// expiry/lost worker still converges).
	rows, err := s.Store.Pool.Query(ctx, `SELECT id, tenant_id FROM sandboxes
		WHERE state IN ('ready','running','stopping') AND expires_at IS NOT NULL AND expires_at < $1`, now)
	if err != nil {
		return rep, err
	}
	type expiry struct{ id, tenant string }
	var expiries []expiry
	for rows.Next() {
		var e expiry
		if err := rows.Scan(&e.id, &e.tenant); err != nil {
			rows.Close()
			return rep, err
		}
		expiries = append(expiries, e)
	}
	rows.Close()
	for _, e := range expiries {
		if _, err := s.destroySandbox(ctx, e.tenant, e.id, true, "ttl", "reconcile"); err == nil {
			rep.TTLDestroyed = append(rep.TTLDestroyed, e.id)
		}
	}

	// Stopping sandboxes whose worker delete failed (non-force DELETE returns
	// 502 and leaves state=stopping) are retried and finalized after
	// StoppingTimeout. Without this they would hold quota forever because
	// heartbeats keep renewing their lease.
	if stopRows, serr := s.Store.Pool.Query(ctx, `SELECT id, tenant_id FROM sandboxes
		WHERE state='stopping' AND updated_at < $1`, now.Add(-s.Config.StoppingTimeout)); serr == nil {
		type stopping struct{ id, tenant string }
		var stops []stopping
		for stopRows.Next() {
			var st stopping
			if err := stopRows.Scan(&st.id, &st.tenant); err == nil {
				stops = append(stops, st)
			}
		}
		stopRows.Close()
		for _, st := range stops {
			if _, err := s.destroySandbox(ctx, st.tenant, st.id, true, "stopping_timeout", "reconcile"); err == nil {
				rep.TTLDestroyed = append(rep.TTLDestroyed, st.id)
			}
		}
	}

	tag, err := s.Store.Pool.Exec(ctx, `DELETE FROM quota_reservations WHERE expires_at < now()`)
	if err == nil {
		rep.ReservationsReaped = tag.RowsAffected()
	} else {
		return rep, err
	}
	itag, err := s.Store.Pool.Exec(ctx, `UPDATE idempotency_keys SET state='expired', updated_at=now()
		WHERE state='pending' AND created_at < now() - ($1 * interval '1 second')`, s.Config.IdempotencyPendingTimeout.Seconds())
	if err == nil {
		rep.IdempotencyExpired = itag.RowsAffected()
	} else {
		return rep, err
	}
	{
		tx, err := s.Store.Pool.Begin(ctx)
		if err != nil {
			return rep, err
		}
		rows, err := tx.Query(ctx, `UPDATE approvals SET status='expired'
			WHERE status='pending' AND expires_at IS NOT NULL AND expires_at < now()
			RETURNING id, tenant_id, COALESCE(sandbox_id,'')`)
		if err != nil {
			_ = tx.Rollback(ctx)
			return rep, err
		}
		type expiredApproval struct{ id, tenant, sandbox string }
		var expired []expiredApproval
		for rows.Next() {
			var e expiredApproval
			if err := rows.Scan(&e.id, &e.tenant, &e.sandbox); err != nil {
				rows.Close()
				_ = tx.Rollback(ctx)
				return rep, err
			}
			expired = append(expired, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			_ = tx.Rollback(ctx)
			return rep, err
		}
		for _, e := range expired {
			if err := store.InsertAudit(ctx, tx, e.tenant, e.sandbox, "approval_expired", "reaper", map[string]any{"approval_id": e.id}); err != nil {
				_ = tx.Rollback(ctx)
				return rep, err
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return rep, err
		}
		rep.ApprovalsExpired = int64(len(expired))
	}
	if n, serr := s.ReapSnapshots(ctx); serr == nil {
		rep.SnapshotsDeleted = n
	} else {
		return rep, serr
	}
	return rep, nil
}
