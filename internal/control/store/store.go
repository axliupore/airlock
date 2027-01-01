// Package store is the Postgres persistence layer for the Airlock control
// plane. All tenant-scoped queries take tenant_id explicitly.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/axliupore/airlock/internal/control/lease"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound            = errors.New("store: not found")
	ErrConflict            = errors.New("store: conflict")
	ErrUnauthorized        = errors.New("store: unauthorized")
	ErrIdempotencyProgress = errors.New("store: idempotency key in progress")
)

// DBTX is satisfied by both *pgxpool.Pool and pgx.Tx.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store wraps a pgx connection pool.
type Store struct {
	Pool *pgxpool.Pool
}

// Open connects to Postgres and pings the server.
func Open(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: parse dsn: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	return &Store{Pool: pool}, nil
}

// Close closes the pool.
func (s *Store) Close() { s.Pool.Close() }

// Audit append helper. audit_events is append-only (enforced by trigger).
func InsertAudit(ctx context.Context, q DBTX, tenantID, sandboxID, kind, actor string, payload any) error {
	var raw []byte
	if payload != nil {
		var err error
		raw, err = json.Marshal(payload)
		if err != nil {
			return err
		}
	} else {
		raw = []byte("{}")
	}
	var tid, sid, act *string
	if tenantID != "" {
		tid = &tenantID
	}
	if sandboxID != "" {
		sid = &sandboxID
	}
	if actor != "" {
		act = &actor
	}
	_, err := q.Exec(ctx, `INSERT INTO audit_events (tenant_id, sandbox_id, kind, actor, payload) VALUES ($1,$2,$3,$4,$5)`, tid, sid, kind, act, raw)
	return err
}

// Quotas are tenant quota dimensions (DESIGN 5.4).
type Quotas struct {
	MaxSandboxes      int64 `json:"max_sandboxes"`
	MaxVCPUMilli      int64 `json:"max_vcpu_milli"`
	MaxMemoryBytes    int64 `json:"max_memory_bytes"`
	MaxSnapshots      int64 `json:"max_snapshots"`
	MaxSnapshotBytes  int64 `json:"max_snapshot_bytes"`
	EgressBytesPerDay int64 `json:"egress_bytes_per_day"`
	ExecPerMin        int64 `json:"exec_per_min"`
}

// DefaultQuotas are used when a tenant has no tenant_quotas row.
func DefaultQuotas() Quotas {
	return Quotas{
		MaxSandboxes: 20, MaxVCPUMilli: 16000, MaxMemoryBytes: 16 << 30,
		MaxSnapshots: 100, MaxSnapshotBytes: 10 << 30, EgressBytesPerDay: 1 << 30, ExecPerMin: 120,
	}
}

// --- tenants & api keys ---

func (s *Store) CreateTenant(ctx context.Context, id, name string) error {
	if name == "" {
		name = id
	}
	_, err := s.Pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1,$2) ON CONFLICT (id) DO NOTHING`, id, name)
	return err
}

func HashAPIKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// CreateAPIKey inserts a new API key (only its hash is stored) and returns
// the plaintext key once. Key format: ak_<32 hex>.
func (s *Store) CreateAPIKey(ctx context.Context, tenantID string, scopes []string) (plaintext, id string, err error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	plaintext = "ak_" + hex.EncodeToString(b[:])
	var ib [8]byte
	if _, err := rand.Read(ib[:]); err != nil {
		return "", "", err
	}
	id = "key_" + hex.EncodeToString(ib[:])
	if scopes == nil {
		scopes = []string{}
	}
	_, err = s.Pool.Exec(ctx, `INSERT INTO api_keys (id, tenant_id, key_hash, scopes) VALUES ($1,$2,$3,$4)`, id, tenantID, HashAPIKey(plaintext), scopes)
	if err != nil {
		return "", "", err
	}
	return plaintext, id, nil
}

// Principal is the authenticated API key context.
type Principal struct {
	TenantID string
	KeyID    string
	Scopes   []string
}

func (p Principal) HasScope(scope string) bool {
	for _, sc := range p.Scopes {
		if sc == scope || sc == "admin" {
			return true
		}
	}
	return false
}

// Authenticate resolves a Bearer API key to its tenant and scopes.
func (s *Store) Authenticate(ctx context.Context, key string) (Principal, error) {
	if key == "" {
		return Principal{}, ErrUnauthorized
	}
	var p Principal
	err := s.Pool.QueryRow(ctx, `SELECT id, tenant_id, scopes FROM api_keys WHERE key_hash=$1 AND revoked_at IS NULL`, HashAPIKey(key)).Scan(&p.KeyID, &p.TenantID, &p.Scopes)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, ErrUnauthorized
	}
	if err != nil {
		return Principal{}, err
	}
	return p, nil
}

// --- templates ---

type Template struct {
	Name      string          `json:"name"`
	Version   string          `json:"version"`
	Manifest  json.RawMessage `json:"manifest"`
	CreatedAt time.Time       `json:"created_at"`
}

func (s *Store) UpsertTemplate(ctx context.Context, name, version string, manifest json.RawMessage) error {
	if name == "" || version == "" {
		return errors.New("store: template name and version required")
	}
	if len(manifest) == 0 || !json.Valid(manifest) {
		return errors.New("store: invalid template manifest json")
	}
	_, err := s.Pool.Exec(ctx, `INSERT INTO templates (name, version, manifest) VALUES ($1,$2,$3)
		ON CONFLICT (name, version) DO UPDATE SET manifest=EXCLUDED.manifest`, name, version, manifest)
	return err
}

// GetTemplate returns the newest version of a template by name.
func (s *Store) GetTemplate(ctx context.Context, name string) (Template, error) {
	var t Template
	err := s.Pool.QueryRow(ctx, `SELECT name, version, manifest, created_at FROM templates WHERE name=$1 ORDER BY created_at DESC, version DESC LIMIT 1`, name).
		Scan(&t.Name, &t.Version, &t.Manifest, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

func (s *Store) ListTemplates(ctx context.Context) ([]Template, error) {
	rows, err := s.Pool.Query(ctx, `SELECT DISTINCT ON (name) name, version, manifest, created_at FROM templates ORDER BY name, created_at DESC, version DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Template
	for rows.Next() {
		var t Template
		if err := rows.Scan(&t.Name, &t.Version, &t.Manifest, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// --- workers ---

type Worker struct {
	ID            string          `json:"id"`
	Endpoint      string          `json:"endpoint"`
	Version       string          `json:"version"`
	Capacity      json.RawMessage `json:"capacity"`
	Warm          json.RawMessage `json:"warm"`
	Usage         json.RawMessage `json:"usage"`
	LastHeartbeat *time.Time      `json:"last_heartbeat"`
	State         string          `json:"state"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// WorkerEnrollmentHash returns the stored enrollment-secret hash for id.
func (s *Store) WorkerEnrollmentHash(ctx context.Context, id string) (string, error) {
	var hash string
	err := s.Pool.QueryRow(ctx, `SELECT COALESCE(enrollment_secret_hash,'') FROM workers WHERE id=$1`, id).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return hash, err
}

// CreateWorker inserts a new worker row and its enrollment-secret hash. It
// fails with ErrConflict when the id already exists (insert-only, so a
// concurrent first registration cannot overwrite another worker's endpoint).
func (s *Store) CreateWorker(ctx context.Context, w Worker, secretHash string) error {
	if w.ID == "" || w.Endpoint == "" {
		return errors.New("store: worker id and endpoint required")
	}
	if len(w.Capacity) == 0 {
		w.Capacity = json.RawMessage(`{}`)
	}
	tag, err := s.Pool.Exec(ctx, `INSERT INTO workers (id, endpoint, version, capacity, state, last_heartbeat, enrollment_secret_hash)
		VALUES ($1,$2,$3,$4,'online',now(),$5) ON CONFLICT (id) DO NOTHING`,
		w.ID, w.Endpoint, w.Version, w.Capacity, secretHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}

// RegisterWorker upserts a worker that has already authenticated with its
// enrollment secret. The enrollment hash is not modified here.
func (s *Store) RegisterWorker(ctx context.Context, w Worker) (Worker, error) {
	if w.ID == "" || w.Endpoint == "" {
		return Worker{}, errors.New("store: worker id and endpoint required")
	}
	if len(w.Capacity) == 0 {
		w.Capacity = json.RawMessage(`{}`)
	}
	row := s.Pool.QueryRow(ctx, `INSERT INTO workers (id, endpoint, version, capacity, state, last_heartbeat)
		VALUES ($1,$2,$3,$4,'online',now())
		ON CONFLICT (id) DO UPDATE SET endpoint=EXCLUDED.endpoint, version=EXCLUDED.version,
			capacity=EXCLUDED.capacity, state='online', last_heartbeat=now(), updated_at=now()
		RETURNING id, endpoint, version, capacity, warm, usage, last_heartbeat, state, created_at, updated_at`,
		w.ID, w.Endpoint, w.Version, w.Capacity)
	return scanWorker(row)
}

// SetWorkerEnrollmentHash binds (or rotates) a worker's enrollment secret.
func (s *Store) SetWorkerEnrollmentHash(ctx context.Context, id, secretHash string) error {
	tag, err := s.Pool.Exec(ctx, `UPDATE workers SET enrollment_secret_hash=$2, updated_at=now() WHERE id=$1 AND enrollment_secret_hash=''`, id, secretHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}

func scanWorker(row pgx.Row) (Worker, error) {
	var w Worker
	err := row.Scan(&w.ID, &w.Endpoint, &w.Version, &w.Capacity, &w.Warm, &w.Usage, &w.LastHeartbeat, &w.State, &w.CreatedAt, &w.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

func (s *Store) GetWorker(ctx context.Context, id string) (Worker, error) {
	return scanWorker(s.Pool.QueryRow(ctx, `SELECT id, endpoint, version, capacity, warm, usage, last_heartbeat, state, created_at, updated_at FROM workers WHERE id=$1`, id))
}

func (s *Store) ListWorkers(ctx context.Context) ([]Worker, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, endpoint, version, capacity, warm, usage, last_heartbeat, state, created_at, updated_at FROM workers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Worker
	for rows.Next() {
		w, err := scanWorker(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// LeaseRef is one (sandbox_id, epoch) pair sent by a worker heartbeat.
type LeaseRef struct {
	SandboxID string `json:"sandbox_id"`
	Epoch     int64  `json:"epoch"`
}

// Heartbeat updates worker liveness/metadata and renews the worker's leases in
// one transaction with a single batched UPDATE ... RETURNING. Leases that are
// missing or whose epoch/worker no longer matches are absent from renewed, so
// the worker fencing-destroys those local sandboxes.
func (s *Store) Heartbeat(ctx context.Context, id string, usage, warm json.RawMessage, refs []LeaseRef, leaseTTL time.Duration) ([]string, error) {
	if len(usage) == 0 {
		usage = json.RawMessage(`{}`)
	}
	if len(warm) == 0 {
		warm = json.RawMessage(`{}`)
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `UPDATE workers SET last_heartbeat=now(), state='online', usage=$2, warm=$3, updated_at=now() WHERE id=$1`, id, usage, warm)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	lrefs := make([]lease.Ref, len(refs))
	for i, r := range refs {
		lrefs[i] = lease.Ref{SandboxID: r.SandboxID, Epoch: r.Epoch}
	}
	renewed, err := lease.Renew(ctx, tx, id, lrefs, leaseTTL)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return renewed, nil
}

// MarkOfflineWorkers marks online workers whose last heartbeat is older than
// threshold as offline (stops scheduling; leases handled separately).
func (s *Store) MarkOfflineWorkers(ctx context.Context, threshold time.Duration) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE workers SET state='offline', updated_at=now()
		WHERE state='online' AND (last_heartbeat IS NULL OR last_heartbeat < now() - ($1 * interval '1 second'))`, threshold.Seconds())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// WorkerHeartbeatAges returns seconds since last heartbeat per worker.
func (s *Store) WorkerHeartbeatAges(ctx context.Context) (map[string]float64, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, COALESCE(EXTRACT(EPOCH FROM (now() - last_heartbeat)), 1e9)::float8 FROM workers`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]float64{}
	for rows.Next() {
		var id string
		var age float64
		if err := rows.Scan(&id, &age); err != nil {
			return nil, err
		}
		out[id] = age
	}
	return out, rows.Err()
}

// ActiveSandboxCounts returns (template, tier) -> count for active states.
func (s *Store) ActiveSandboxCounts(ctx context.Context) (map[[2]string]int, error) {
	rows, err := s.Pool.Query(ctx, `SELECT template, tier, count(*) FROM sandboxes WHERE state IN ('creating','ready','running','stopping') GROUP BY template, tier`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[[2]string]int{}
	for rows.Next() {
		var template, tier string
		var n int
		if err := rows.Scan(&template, &tier, &n); err != nil {
			return nil, err
		}
		out[[2]string{template, tier}] = n
	}
	return out, rows.Err()
}

// TrimAndHash returns a truncated command preview and sha256 hash for audit.
func TrimAndHash(parts []string, max int) (preview, hash string) {
	if max <= 0 {
		max = 256
	}
	joined := strings.Join(parts, " ")
	if len(joined) > max {
		joined = joined[:max]
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return joined, hex.EncodeToString(sum[:])
}
