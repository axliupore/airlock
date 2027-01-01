package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/scheduler"
	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/internal/store/blob"
	"github.com/axliupore/airlock/pkg/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SnapshotLayer describes one layer inside a snapshot manifest.
type SnapshotLayer struct {
	Kind      string `json:"kind"`
	Digest    string `json:"digest"`
	SizeBytes int64  `json:"size_bytes"`
	Key       string `json:"key"`
}

// Snapshot is the API view of the snapshots table.
type Snapshot struct {
	ID        string          `json:"id"`
	TenantID  string          `json:"tenant_id,omitempty"`
	Template  string          `json:"template"`
	Name      string          `json:"name,omitempty"`
	Digest    string          `json:"digest,omitempty"`
	Layers    []SnapshotLayer `json:"layers,omitempty"`
	SizeBytes int64           `json:"size_bytes"`
	State     string          `json:"state"`
	Refcount  int             `json:"refcount"`
	CreatedAt time.Time       `json:"created_at"`
	DeletedAt *time.Time      `json:"deleted_at,omitempty"`
}

const snapshotSelect = `SELECT id, tenant_id, template, COALESCE(name,''), COALESCE(digest,''), layers,
	size_bytes, state, refcount, created_at, deleted_at FROM snapshots`

func scanSnapshot(row pgx.Row) (Snapshot, error) {
	var sn Snapshot
	var layersRaw []byte
	err := row.Scan(&sn.ID, &sn.TenantID, &sn.Template, &sn.Name, &sn.Digest, &layersRaw,
		&sn.SizeBytes, &sn.State, &sn.Refcount, &sn.CreatedAt, &sn.DeletedAt)
	if err == nil && len(layersRaw) > 0 {
		_ = json.Unmarshal(layersRaw, &sn.Layers)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return Snapshot{}, errNotFound("snapshot_not_found", "snapshot not found")
	}
	return sn, err
}

func loadSnapshotQuotas(ctx context.Context, tx pgx.Tx, tenantID string) (store.Quotas, error) {
	quotas := store.DefaultQuotas()
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT quotas FROM tenant_quotas WHERE tenant_id=$1`, tenantID).Scan(&raw)
	if err == nil && len(raw) > 0 {
		if jerr := json.Unmarshal(raw, &quotas); jerr != nil {
			return quotas, fmt.Errorf("invalid tenant quotas: %w", jerr)
		}
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return quotas, err
	}
	return quotas, nil
}

func checkSnapshotQuotaTx(ctx context.Context, tx pgx.Tx, tenantID string, addCount, addBytes int64) error {
	quotas, err := loadSnapshotQuotas(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	var count, usedBytes int64
	if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(size_bytes),0) FROM snapshots WHERE tenant_id=$1 AND state <> 'deleted'`, tenantID).
		Scan(&count, &usedBytes); err != nil {
		return err
	}
	fail := func(dim string, limit, used, requested int64) error {
		return &APIError{
			Status: http.StatusTooManyRequests, Code: "quota_exceeded", RetryAfter: 1,
			Message: fmt.Sprintf("quota exceeded for %s: limit %d, used %d, requested %d", dim, limit, used, requested),
			Details: map[string]any{"dimension": dim, "limit": limit, "used": used, "requested": requested},
		}
	}
	if count+addCount > quotas.MaxSnapshots {
		return fail("max_snapshots", quotas.MaxSnapshots, count, addCount)
	}
	if usedBytes+addBytes > quotas.MaxSnapshotBytes {
		return fail("max_snapshot_bytes", quotas.MaxSnapshotBytes, usedBytes, addBytes)
	}
	return nil
}

// CreateSnapshot archives the sandbox upper layer into the BlobStore and
// records a new active snapshot (freeze -> syncfs -> tar+zstd -> unfreeze).
func (s *Service) CreateSnapshot(ctx context.Context, p store.Principal, sandboxID, name string) (Snapshot, error) {
	if len(name) > 200 {
		return Snapshot{}, errBadRequest("invalid_request", "name is too long")
	}
	if s.Blob == nil {
		return Snapshot{}, &APIError{Status: http.StatusServiceUnavailable, Code: "blob_store_unavailable", Message: "snapshot blob store is not configured"}
	}
	if s.WorkerClient == nil {
		return Snapshot{}, &APIError{Status: http.StatusServiceUnavailable, Code: "worker_unavailable", Message: "worker client unavailable"}
	}
	var state, template, workerID, endpoint string
	var specRaw []byte
	err := s.Store.Pool.QueryRow(ctx, `SELECT s.state, s.template, COALESCE(s.worker_id,''), COALESCE(w.endpoint,''), s.spec
		FROM sandboxes s LEFT JOIN workers w ON w.id=s.worker_id WHERE s.id=$1 AND s.tenant_id=$2`, sandboxID, p.TenantID).
		Scan(&state, &template, &workerID, &endpoint, &specRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return Snapshot{}, errNotFound("sandbox_not_found", "sandbox not found")
	}
	if err != nil {
		return Snapshot{}, err
	}
	if state != "ready" && state != "running" {
		return Snapshot{}, errConflict("sandbox_not_active", fmt.Sprintf("sandbox state %q cannot be snapshotted", state))
	}
	if workerID == "" || endpoint == "" {
		return Snapshot{}, &APIError{Status: http.StatusServiceUnavailable, Code: "worker_unavailable", Message: "sandbox worker endpoint unavailable"}
	}
	// Pre-check snapshot count quota before archiving.
	{
		tx, err := s.Store.Pool.Begin(ctx)
		if err != nil {
			return Snapshot{}, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "quota:"+p.TenantID); err != nil {
			return Snapshot{}, err
		}
		if err := checkSnapshotQuotaTx(ctx, tx, p.TenantID, 1, 0); err != nil {
			return Snapshot{}, err
		}
		_ = tx.Commit(ctx)
	}
	start := time.Now()
	tok, _, err := s.IssueInternalToken(workerID)
	if err != nil {
		return Snapshot{}, err
	}
	sctx, cancel := context.WithTimeout(ctx, s.Config.WorkerSnapshotTimeout)
	defer cancel()
	digestHdr, body, err := s.WorkerClient.SnapshotSandbox(sctx, endpoint, tok, sandboxID)
	if err != nil {
		return Snapshot{}, &APIError{Status: http.StatusBadGateway, Code: "worker_snapshot_failed", Message: err.Error()}
	}
	defer body.Close()
	// Spool the archive to a temp file so its digest is known before we take
	// the per-digest blob GC lock (and before any content-addressed write).
	spool, err := os.CreateTemp("", "airlock-snapshot-*")
	if err != nil {
		return Snapshot{}, err
	}
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
	}()
	h := sha256.New()
	size, cerr := io.Copy(io.MultiWriter(spool, h), body)
	_ = body.Close()
	if cerr != nil {
		return Snapshot{}, &APIError{Status: http.StatusBadGateway, Code: "snapshot_upload_failed", Message: "failed to read snapshot archive"}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if digestHdr != "" && digestHdr != sum {
		return Snapshot{}, &APIError{Status: http.StatusBadGateway, Code: "snapshot_digest_mismatch", Message: "worker digest does not match received archive"}
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return Snapshot{}, err
	}
	// Serialize blob publication + row registration against concurrent GC of
	// the same content digest. The lock is held until the snapshot row commits.
	lockConn, releaseBlob, err := s.lockBlobDigest(ctx, sum)
	if err != nil {
		return Snapshot{}, err
	}
	defer releaseBlob()
	if _, putSum, perr := s.Blob.Put(ctx, "", spool); perr != nil {
		return Snapshot{}, &APIError{Status: http.StatusBadGateway, Code: "snapshot_upload_failed", Message: "failed to store snapshot archive"}
	} else if putSum != sum {
		return Snapshot{}, &APIError{Status: http.StatusBadGateway, Code: "snapshot_digest_mismatch", Message: "stored digest does not match received archive"}
	}
	snapID := randomID("snap_", 8)
	now := s.now()
	layers := []SnapshotLayer{{Kind: "upper", Digest: sum, SizeBytes: size, Key: blob.ContentKey(sum)}}
	layersJSON, _ := json.Marshal(layers)
	manifestKey := "snapshots/" + p.TenantID + "/" + snapID + "/manifest.json"
	var templateManifest json.RawMessage
	// All DB work while the digest lock is held runs on the same connection
	// (never borrow a second pooled connection) to avoid a pool-exhaustion
	// deadlock when many creates contend on the same digest.
	_ = lockConn.QueryRow(ctx, `SELECT manifest FROM templates WHERE name=$1 ORDER BY created_at DESC LIMIT 1`, template).Scan(&templateManifest)
	manifest := map[string]any{
		"snapshot_id": snapID, "tenant_id": p.TenantID, "template": template,
		"name": name, "upper_digest": sum, "size_bytes": size, "layers": layers,
		"template_manifest": templateManifest, "state": "active", "created_at": now,
		"semantics": "filesystem-only consistency; processes/memory are not snapshotted",
	}
	manifestBytes, _ := json.Marshal(manifest)
	if _, _, err := s.Blob.Put(ctx, manifestKey, bytes.NewReader(manifestBytes)); err != nil {
		s.deleteBlobIfUnreferencedOn(ctx, lockConn, sum)
		return Snapshot{}, &APIError{Status: http.StatusBadGateway, Code: "snapshot_manifest_failed", Message: err.Error()}
	}
	cleanupBlobs := func() {
		// cleanupCtx detaches from request cancellation but the query must run
		// on the locked connection; bound it with a short timeout on that conn.
		_ = s.Blob.Delete(ctx, manifestKey)
		s.deleteBlobIfUnreferencedOn(ctx, lockConn, sum)
	}
	tx, err := lockConn.Begin(ctx)
	if err != nil {
		cleanupBlobs()
		return Snapshot{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "quota:"+p.TenantID); err != nil {
		cleanupBlobs()
		return Snapshot{}, err
	}
	if err := checkSnapshotQuotaTx(ctx, tx, p.TenantID, 1, size); err != nil {
		_ = tx.Rollback(ctx)
		cleanupBlobs()
		return Snapshot{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO snapshots
		(id, tenant_id, template, layers, size_bytes, state, refcount, created_at, name, digest, manifest_key, source_spec)
		VALUES ($1,$2,$3,$4,$5,'active',0,$6,$7,$8,$9,$10)`,
		snapID, p.TenantID, template, layersJSON, size, now, name, sum, manifestKey, specRaw); err != nil {
		_ = tx.Rollback(ctx)
		cleanupBlobs()
		return Snapshot{}, err
	}
	day := now.UTC().Format("2006-01-02")
	if _, err := tx.Exec(ctx, `INSERT INTO usage_daily (tenant_id, day, snapshot_bytes) VALUES ($1,$2::date,$3)
		ON CONFLICT (tenant_id, day) DO UPDATE SET snapshot_bytes = usage_daily.snapshot_bytes + EXCLUDED.snapshot_bytes`,
		p.TenantID, day, size); err != nil {
		return Snapshot{}, err
	}
	if err := store.InsertAudit(ctx, tx, p.TenantID, sandboxID, "snapshot_created", "api:"+p.KeyID, map[string]any{
		"snapshot_id": snapID, "digest": sum, "size_bytes": size, "template": template,
	}); err != nil {
		return Snapshot{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Snapshot{}, err
	}
	elapsed := s.now().Sub(start)
	if s.Metrics != nil {
		s.Metrics.Inc("airlock_snapshot_operations_total", "Snapshot operations", obsLabels("op", "create", "result", "success"))
		s.Metrics.Observe("airlock_snapshot_create_seconds", "Snapshot create duration", obsLabels("template", template), elapsed.Seconds())
		s.Metrics.Add("airlock_snapshot_bytes_total", "Snapshot archive bytes", obsLabels("op", "create"), float64(size))
	}
	return Snapshot{
		ID: snapID, TenantID: p.TenantID, Template: template, Name: name, Digest: sum,
		Layers: layers, SizeBytes: size, State: "active", Refcount: 0, CreatedAt: now,
	}, nil
}

// lockBlobDigest takes a session-level advisory lock keyed by content digest
// and returns a release function. Snapshot creation holds it from before the
// blob is published until the referencing SQL row commits; GC holds it while
// re-counting references and deleting the blob. This closes the race where GC
// counts zero refs and deletes a blob that a concurrent create just stored but
// has not yet registered in its row.
func (s *Service) lockBlobDigest(ctx context.Context, digest string) (*pgxpool.Conn, func(), error) {
	conn, err := s.Store.Pool.Acquire(ctx)
	if err != nil {
		return nil, nil, err
	}
	key := "blobgc:" + digest
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtext($1)::bigint)`, key); err != nil {
		conn.Release()
		return nil, nil, err
	}
	return conn, func() {
		uctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(uctx, `SELECT pg_advisory_unlock(hashtext($1)::bigint)`, key)
		conn.Release()
	}, nil
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// deleteBlobIfUnreferencedOn deletes a content-addressed blob only when no
// snapshot row references it. Callers must already hold lockBlobDigest and
// pass the locked connection so no second pooled connection is needed.
func (s *Service) deleteBlobIfUnreferencedOn(ctx context.Context, q rowQuerier, digest string) {
	if s.Blob == nil || digest == "" {
		return
	}
	var n int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM snapshots WHERE digest=$1 AND state IN ('active','deleting')`, digest).Scan(&n); err != nil || n > 0 {
		return
	}
	_ = s.Blob.Delete(ctx, blob.ContentKey(digest))
}

// ListSnapshots lists tenant snapshots (deleted tombstones excluded unless
// includeDeleted is true).
func (s *Service) ListSnapshots(ctx context.Context, tenantID string, includeDeleted bool) ([]Snapshot, error) {
	q := snapshotSelect + ` WHERE tenant_id=$1`
	if !includeDeleted {
		q += ` AND state <> 'deleted'`
	}
	q += ` ORDER BY created_at DESC, id DESC`
	rows, err := s.Store.Pool.Query(ctx, q, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Snapshot{}
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

// DeleteSnapshot tombstones a snapshot: active -> deleting -> deleted. With
// active forks and force=false it returns 409 snapshot_in_use. When no forks
// reference it, purge is attempted immediately; otherwise the background GC
// (<SnapshotGCGrace>) completes the state machine.
func (s *Service) DeleteSnapshot(ctx context.Context, p store.Principal, id string, force bool) (Snapshot, error) {
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	sn, err := scanSnapshot(tx.QueryRow(ctx, snapshotSelect+` WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, id, p.TenantID))
	if err != nil {
		return Snapshot{}, err
	}
	switch sn.State {
	case "deleted", "deleting":
		_ = tx.Commit(ctx)
	default:
		if sn.Refcount > 0 && !force {
			return Snapshot{}, &APIError{Status: http.StatusConflict, Code: "snapshot_in_use", Message: fmt.Sprintf("snapshot has %d active fork(s); use force=true or delete them first", sn.Refcount), Details: map[string]any{"refcount": sn.Refcount}}
		}
		if _, err := tx.Exec(ctx, `UPDATE snapshots SET state='deleting', delete_requested_at=COALESCE(delete_requested_at, now()), cache_purged=false WHERE id=$1`, id); err != nil {
			return Snapshot{}, err
		}
		if err := store.InsertAudit(ctx, tx, p.TenantID, "", "snapshot_delete_requested", "api:"+p.KeyID, map[string]any{
			"snapshot_id": id, "force": force, "refcount": sn.Refcount,
		}); err != nil {
			return Snapshot{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Snapshot{}, err
		}
		sn.State = "deleting"
	}
	if sn.State == "deleting" && sn.Refcount == 0 {
		_ = s.purgeSnapshot(ctx, id)
		cur, err := scanSnapshot(s.Store.Pool.QueryRow(ctx, snapshotSelect+` WHERE id=$1`, id))
		if err == nil {
			return cur, nil
		}
	}
	return sn, nil
}

// purgeSnapshot performs one idempotent GC attempt for a deleting snapshot
// with refcount 0: notify online workers to drop local layer caches, delete
// manifest, delete upper blob if unreferenced, mark deleted.
func (s *Service) purgeSnapshot(ctx context.Context, id string) error {
	sn, err := scanSnapshot(s.Store.Pool.QueryRow(ctx, snapshotSelect+` WHERE id=$1`, id))
	if err != nil {
		return err
	}
	if sn.State != "deleting" || sn.Refcount > 0 {
		return nil
	}
	var lockConn *pgxpool.Conn
	if sn.Digest != "" {
		conn, releaseBlob, lerr := s.lockBlobDigest(ctx, sn.Digest)
		if lerr != nil {
			return lerr
		}
		lockConn = conn
		defer releaseBlob()
	}
	q := rowQuerier(s.Store.Pool)
	if lockConn != nil {
		q = lockConn
	}
	workers, err := s.Store.ListWorkers(ctx)
	if err != nil {
		return err
	}
	if sn.Digest != "" && s.WorkerClient != nil {
		for _, w := range workers {
			if w.State != "online" || w.Endpoint == "" {
				// Offline workers purge on next reconcile via CachedLayers.
				continue
			}
			tok, _, terr := s.IssueInternalToken(w.ID)
			if terr != nil {
				return terr
			}
			wctx, cancel := context.WithTimeout(ctx, s.Config.WorkerCallTimeout)
			derr := s.WorkerClient.DeleteSnapshotLayer(wctx, w.Endpoint, tok, sn.Digest)
			cancel()
			if derr != nil {
				return derr
			}
		}
	}
	if s.Blob != nil {
		var mkey string
		if err := q.QueryRow(ctx, `SELECT COALESCE(manifest_key,'') FROM snapshots WHERE id=$1`, id).Scan(&mkey); err == nil && mkey != "" {
			if derr := s.Blob.Delete(ctx, mkey); derr != nil && !errors.Is(derr, blob.ErrNotFound) {
				return derr
			}
		}
		if sn.Digest != "" {
			var refs int
			if err := q.QueryRow(ctx, `SELECT count(*) FROM snapshots WHERE digest=$1 AND id<>$2 AND state IN ('active','deleting')`, sn.Digest, id).Scan(&refs); err != nil {
				return err
			}
			if refs == 0 {
				if derr := s.Blob.Delete(ctx, blob.ContentKey(sn.Digest)); derr != nil && !errors.Is(derr, blob.ErrNotFound) {
					return derr
				}
			}
		}
	}
	var tx pgx.Tx
	if lockConn != nil {
		tx, err = lockConn.Begin(ctx)
	} else {
		tx, err = s.Store.Pool.Begin(ctx)
	}
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE snapshots SET state='deleted', cache_purged=true, deleted_at=now()
		WHERE id=$1 AND state='deleting' AND refcount=0`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		if err := store.InsertAudit(ctx, tx, sn.TenantID, "", "snapshot_deleted", "gc", map[string]any{
			"snapshot_id": id, "digest": sn.Digest,
		}); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if s.Metrics != nil && tag.RowsAffected() > 0 {
		s.Metrics.Inc("airlock_snapshot_operations_total", "Snapshot operations", obsLabels("op", "delete", "result", "success"))
	}
	return nil
}

// ReapSnapshots retries deleting snapshots past the grace period and returns
// the number finalized.
func (s *Service) ReapSnapshots(ctx context.Context) (int64, error) {
	now := s.now()
	rows, err := s.Store.Pool.Query(ctx, `SELECT id FROM snapshots
		WHERE state='deleting' AND refcount=0 AND COALESCE(delete_requested_at, created_at) < $1`, now.Add(-s.Config.SnapshotGCGrace))
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	var done int64
	var lastErr error
	for _, id := range ids {
		if err := s.purgeSnapshot(ctx, id); err != nil {
			lastErr = err
			continue
		}
		done++
	}
	return done, lastErr
}

func (s *Service) forkSlot(snapshotID string) (release func(), ok bool) {
	s.forkMu.Lock()
	defer s.forkMu.Unlock()
	if s.forkSems == nil {
		s.forkSems = map[string]chan struct{}{}
	}
	sem := s.forkSems[snapshotID]
	if sem == nil {
		sem = make(chan struct{}, 2)
		s.forkSems[snapshotID] = sem
	}
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	default:
		return nil, false
	}
}

// ForkSnapshot creates count new sandboxes from a snapshot on one worker.
// Forked sandboxes share the read-only snapshot lower layer and get fresh
// upper layers, leases, quota admission and refcount increments.
func (s *Service) ForkSnapshot(ctx context.Context, p store.Principal, snapshotID string, count int) ([]SandboxResponse, error) {
	if count == 0 {
		count = 1
	}
	if count < 1 || count > s.Config.MaxForkCount {
		return nil, errBadRequest("invalid_fork_count", fmt.Sprintf("count must be between 1 and %d", s.Config.MaxForkCount))
	}
	if s.Blob == nil {
		return nil, &APIError{Status: http.StatusServiceUnavailable, Code: "blob_store_unavailable", Message: "snapshot blob store is not configured"}
	}
	release, ok := s.forkSlot(snapshotID)
	if !ok {
		return nil, &APIError{Status: http.StatusTooManyRequests, Code: "fork_in_progress", Message: "too many concurrent forks for this snapshot", RetryAfter: 1}
	}
	defer release()
	start := time.Now()
	now := s.now()
	var (
		digest    string
		manifestK string
		template  string
		specRaw   []byte
	)
	type forkedRow struct {
		id      string
		spec    runtime.Spec
		specRaw []byte
		expires time.Time
	}
	var rows []forkedRow
	// The forked sandbox rows are inserted in the same transaction below as
	// state='creating' and count toward quota; a separate reservation row
	// would double-count them.
	reservationID := ""
	var sel scheduler.Selection
	var internalTok string

	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "quota:"+p.TenantID); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT template, COALESCE(digest,''), COALESCE(manifest_key,''), source_spec
		FROM snapshots WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, snapshotID, p.TenantID).
		Scan(&template, &digest, &manifestK, &specRaw); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errNotFound("snapshot_not_found", "snapshot not found")
		}
		return nil, err
	}
	var snapState string
	var snapRef int
	var digestCheck string
	if err := tx.QueryRow(ctx, `SELECT state, refcount, COALESCE(digest,'') FROM snapshots WHERE id=$1 FOR UPDATE`, snapshotID).
		Scan(&snapState, &snapRef, &digestCheck); err != nil {
		return nil, err
	}
	if snapState != "active" {
		return nil, errConflict("snapshot_not_active", fmt.Sprintf("snapshot state %q cannot be forked", snapState))
	}
	if digest == "" {
		return nil, &APIError{Status: http.StatusConflict, Code: "snapshot_invalid", Message: "snapshot has no upper digest"}
	}
	baseSpec := runtime.Spec{}
	if len(specRaw) > 0 {
		_ = json.Unmarshal(specRaw, &baseSpec)
	}
	res := baseSpec.Resources
	if res.CPUMilli <= 0 || res.MemoryBytes <= 0 || res.PidsLimit <= 0 || res.DiskBytes <= 0 {
		def := runtime.Resources{CPUMilli: 1000, MemoryBytes: 512 << 20, PidsLimit: 256, DiskBytes: 512 << 20}
		if res.CPUMilli <= 0 {
			res.CPUMilli = def.CPUMilli
		}
		if res.MemoryBytes <= 0 {
			res.MemoryBytes = def.MemoryBytes
		}
		if res.PidsLimit <= 0 {
			res.PidsLimit = def.PidsLimit
		}
		if res.DiskBytes <= 0 {
			res.DiskBytes = def.DiskBytes
		}
	}
	if res.DiskBytes < 16<<20 {
		return nil, errBadRequest("invalid_request", "snapshot disk_bytes is too small")
	}
	if err := s.checkQuotaTxCount(ctx, tx, p.TenantID, res, int64(count)); err != nil {
		return nil, err
	}
	sel, err = scheduler.SelectBatchFromDB(ctx, tx, template, res, count, now)
	if err != nil {
		if errors.Is(err, scheduler.ErrNoCapacity) {
			return nil, &APIError{Status: http.StatusServiceUnavailable, Code: "no_capacity", Message: "no worker with capacity and template available for fork", RetryAfter: 1}
		}
		return nil, err
	}
	ttl := s.Config.DefaultTTL
	expiresAt := now.Add(ttl)
	rows = make([]forkedRow, 0, count)
	for i := 0; i < count; i++ {
		id := randomID("sb_", 8)
		spec := baseSpec
		spec.ID = id
		spec.Tenant = p.TenantID
		spec.Template = template
		if spec.Tier == "" {
			spec.Tier = runtime.TierNative
		}
		spec.Resources = res
		spec.TTL = ttl
		if spec.Network.Mode == "" {
			spec.Network.Mode = runtime.NetworkNone
		}
		raw, _ := json.Marshal(spec)
		if _, err := tx.Exec(ctx, `INSERT INTO sandboxes
			(id, tenant_id, template, tier, state, worker_id, spec, created_at, updated_at, expires_at, snapshot_id)
			VALUES ($1,$2,$3,$4,'creating',$5,$6,$7,$7,$8,$9)`,
			id, p.TenantID, template, string(spec.Tier), sel.WorkerID, raw, now, expiresAt, snapshotID); err != nil {
			return nil, err
		}
		const epoch int64 = 1
		if _, err := tx.Exec(ctx, `INSERT INTO leases (sandbox_id, worker_id, epoch, expires_at, renewed_at) VALUES ($1,$2,$3,$4,$5)`,
			id, sel.WorkerID, epoch, now.Add(s.Config.LeaseTTL), now); err != nil {
			return nil, err
		}
		if err := store.InsertAudit(ctx, tx, p.TenantID, id, "sandbox_requested", "api:"+p.KeyID, map[string]any{
			"template": template, "worker_id": sel.WorkerID, "snapshot_id": snapshotID, "fork": true,
		}); err != nil {
			return nil, err
		}
		rows = append(rows, forkedRow{id: id, spec: spec, specRaw: raw, expires: expiresAt})
	}
	if err := store.InsertAudit(ctx, tx, p.TenantID, "", "snapshot_fork_requested", "api:"+p.KeyID, map[string]any{
		"snapshot_id": snapshotID, "count": count, "worker_id": sel.WorkerID,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].id
	}
	internalTok, _, err = s.IssueInternalToken(sel.WorkerID)
	if err != nil {
		_ = s.failForkSandboxes(ctx, p.TenantID, ids, reservationID, err)
		return nil, &APIError{Status: http.StatusInternalServerError, Code: "internal_error", Message: err.Error()}
	}
	// Ensure the snapshot layer is extracted on the selected worker (local
	// cache by digest; reused across forks).
	layerCtx, layerCancel := context.WithTimeout(ctx, s.Config.WorkerSnapshotTimeout)
	has, herr := s.WorkerClient.HasSnapshotLayer(layerCtx, sel.Endpoint, internalTok, digest)
	if herr == nil && !has {
		rc, oerr := s.Blob.Open(layerCtx, blob.ContentKey(digest))
		if oerr != nil {
			layerCancel()
			_ = s.failForkSandboxes(ctx, p.TenantID, ids, reservationID, oerr)
			return nil, &APIError{Status: http.StatusBadGateway, Code: "snapshot_blob_missing", Message: oerr.Error()}
		}
		perr := s.WorkerClient.PutSnapshotLayer(layerCtx, sel.Endpoint, internalTok, digest, rc)
		_ = rc.Close()
		if perr != nil {
			layerCancel()
			_ = s.failForkSandboxes(ctx, p.TenantID, ids, reservationID, perr)
			return nil, &APIError{Status: http.StatusBadGateway, Code: "snapshot_layer_upload_failed", Message: perr.Error()}
		}
	} else if herr != nil {
		layerCancel()
		_ = s.failForkSandboxes(ctx, p.TenantID, ids, reservationID, herr)
		return nil, &APIError{Status: http.StatusBadGateway, Code: "worker_fork_failed", Message: herr.Error()}
	}
	layerCancel()
	// Parallel create on the selected worker.
	type createRes struct {
		id  string
		err error
	}
	results := make(chan createRes, len(rows))
	semCreate := make(chan struct{}, len(rows))
	for _, r := range rows {
		r := r
		semCreate <- struct{}{}
		go func() {
			defer func() { <-semCreate }()
			cctx, cancel := context.WithTimeout(ctx, s.Config.WorkerSnapshotTimeout)
			defer cancel()
			err := s.WorkerClient.CreateSandbox(cctx, sel.Endpoint, internalTok, execsvc.WorkerCreateRequest{
				SandboxID: r.id, Epoch: 1, Spec: r.spec, SnapshotDigest: digest,
			})
			results <- createRes{id: r.id, err: err}
		}()
	}
	var firstErr error
	createdOK := map[string]bool{}
	for range rows {
		res := <-results
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
			}
		} else {
			createdOK[res.id] = true
		}
	}
	if firstErr != nil {
		// Clean up any worker-local successes and fail all rows atomically.
		for id := range createdOK {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.Config.WorkerCallTimeout)
			_ = s.WorkerClient.DeleteSandbox(dctx, sel.Endpoint, internalTok, id, 1)
			cancel()
		}
		_ = s.failForkSandboxes(ctx, p.TenantID, ids, reservationID, firstErr)
		if s.Metrics != nil {
			s.Metrics.Inc("airlock_snapshot_operations_total", "Snapshot operations", obsLabels("op", "fork", "result", "error"))
		}
		return nil, &APIError{Status: http.StatusBadGateway, Code: "fork_create_failed", Message: firstErr.Error()}
	}
	// Finalize all creating -> ready in one transaction.
	ftx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ftx.Rollback(ctx) }()
	for _, r := range rows {
		// Reconcile may self-heal a creating fork to ready concurrently; accept
		// already-ready rows.
		tag, err := ftx.Exec(ctx, `UPDATE sandboxes SET state='ready', updated_at=now() WHERE id=$1 AND state IN ('creating','ready')`, r.id)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() != 1 {
			return nil, errConflict("sandbox_state_conflict", "forked sandbox was modified concurrently")
		}
		if err := store.InsertAudit(ctx, ftx, p.TenantID, r.id, "sandbox_created", "api:"+p.KeyID, map[string]any{
			"template": template, "worker_id": sel.WorkerID, "warm": false, "snapshot_id": snapshotID,
		}); err != nil {
			return nil, err
		}
	}
	if _, err := ftx.Exec(ctx, `DELETE FROM quota_reservations WHERE id=$1`, reservationID); err != nil {
		return nil, err
	}
	if err := ftx.Commit(ctx); err != nil {
		return nil, err
	}
	out := make([]SandboxResponse, 0, len(rows))
	for _, r := range rows {
		tok, _, terr := s.IssueSandboxTokenFor(p.TenantID, r.id, "api:"+p.KeyID)
		if terr != nil {
			return nil, terr
		}
		out = append(out, SandboxResponse{
			ID: r.id, State: "ready", ExecURL: s.execURL(sel.Endpoint, r.id),
			SandboxToken: tok, ExpiresAt: r.expires, WorkerID: sel.WorkerID, Template: template,
		})
	}
	if s.Metrics != nil {
		elapsed := s.now().Sub(start)
		s.Metrics.Inc("airlock_snapshot_operations_total", "Snapshot operations", obsLabels("op", "fork", "result", "success"))
		s.Metrics.Observe("airlock_snapshot_fork_seconds", "Snapshot fork duration", obsLabels("template", template, "count", fmt.Sprintf("%d", count)), elapsed.Seconds())
	}
	return out, nil
}

func (s *Service) failForkSandboxes(ctx context.Context, tenantID string, ids []string, reservationID string, cause error) error {
	ctx, cancel := cleanupCtx(ctx)
	defer cancel()
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, id := range ids {
		_, _ = tx.Exec(ctx, `UPDATE sandboxes SET state='failed', exit_reason='fork_create_failed', updated_at=now() WHERE id=$1 AND state='creating'`, id)
		_, _ = tx.Exec(ctx, `DELETE FROM leases WHERE sandbox_id=$1`, id)
		_ = store.InsertAudit(ctx, tx, tenantID, id, "sandbox_create_failed", "control", map[string]any{"error": cause.Error(), "phase": "fork"})
	}
	_, _ = tx.Exec(ctx, `DELETE FROM quota_reservations WHERE id=$1`, reservationID)
	return tx.Commit(ctx)
}
