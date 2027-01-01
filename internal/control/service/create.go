package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/scheduler"
	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/pkg/runtime"
	"github.com/jackc/pgx/v5"
)

// CreateSandboxRequest is the POST /v1/sandboxes body.
type CreateSandboxRequest struct {
	Template   string               `json:"template"`
	TTLSeconds int64                `json:"ttl_seconds,omitempty"`
	Resources  *runtime.Resources   `json:"resources,omitempty"`
	Network    *runtime.NetworkSpec `json:"network,omitempty"`
	Env        map[string]string    `json:"env,omitempty"`
	Workdir    string               `json:"workdir,omitempty"`
	Tier       string               `json:"tier,omitempty"`
}

// SandboxResponse is the POST /v1/sandboxes response.
type SandboxResponse struct {
	ID           string    `json:"id"`
	State        string    `json:"state"`
	ExecURL      string    `json:"exec_url"`
	SandboxToken string    `json:"sandbox_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	WorkerID     string    `json:"worker_id,omitempty"`
	Template     string    `json:"template,omitempty"`
}

// CreateSandboxResult supports idempotent replay of raw JSON responses.
type CreateSandboxResult struct {
	Response SandboxResponse
	Raw      []byte
	Status   int
	Replayed bool
}

type templateManifest struct {
	Name      string               `json:"name"`
	Version   string               `json:"version"`
	Workdir   string               `json:"workdir"`
	Env       map[string]string    `json:"env"`
	Resources runtime.Resources    `json:"resources"`
	Network   *runtime.NetworkSpec `json:"network"`
	Tier      string               `json:"tier"`
}

func systemDefaultResources() runtime.Resources {
	return runtime.Resources{CPUMilli: 1000, MemoryBytes: 512 << 20, PidsLimit: 256, DiskBytes: 512 << 20}
}

func pickPositive(vals ...int64) int64 {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

// CreateSandbox creates a sandbox with quota admission, idempotency and
// worker RPC outside the DB transaction.
func (s *Service) CreateSandbox(ctx context.Context, p store.Principal, idempKey string, req CreateSandboxRequest) (CreateSandboxResult, error) {
	if idempKey == "" {
		resp, err := s.createOnce(ctx, p, req)
		if err != nil {
			return CreateSandboxResult{}, err
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			return CreateSandboxResult{}, err
		}
		return CreateSandboxResult{Response: resp, Raw: raw, Status: http.StatusCreated}, nil
	}
	state, status, stored, claimID, err := s.claimIdempotency(ctx, p.TenantID, idempKey)
	if err != nil {
		return CreateSandboxResult{}, err
	}
	switch state {
	case idemReplay:
		var resp SandboxResponse
		_ = json.Unmarshal(stored, &resp)
		if status == 0 {
			status = http.StatusCreated
		}
		// The stored response was captured with a short-lived sandbox token;
		// re-mint a fresh one so a retry hours later does not receive an
		// already-expired token.
		if resp.ID != "" {
			if tok, _, terr := s.IssueSandboxTokenFor(p.TenantID, resp.ID, "api:"+p.KeyID); terr == nil {
				resp.SandboxToken = tok
				if raw, merr := json.Marshal(resp); merr == nil {
					stored = raw
				}
			}
		}
		return CreateSandboxResult{Response: resp, Raw: stored, Status: status, Replayed: true}, nil
	case idemInProgress:
		return CreateSandboxResult{}, &APIError{Status: http.StatusConflict, Code: "idempotency_in_progress", Message: "a request with this Idempotency-Key is still in progress", RetryAfter: 1}
	}
	resp, err := s.createOnce(ctx, p, req)
	if err != nil {
		_ = s.finishIdempotency(ctx, p.TenantID, idempKey, 0, nil, true, claimID)
		return CreateSandboxResult{}, err
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		_ = s.finishIdempotency(ctx, p.TenantID, idempKey, 0, nil, true, claimID)
		return CreateSandboxResult{}, err
	}
	if err := s.finishIdempotency(ctx, p.TenantID, idempKey, http.StatusCreated, raw, false, claimID); err != nil {
		// The sandbox exists; do not fail creation because of bookkeeping.
		_ = s.finishIdempotency(ctx, p.TenantID, idempKey, http.StatusCreated, raw, false, claimID)
	}
	return CreateSandboxResult{Response: resp, Raw: raw, Status: http.StatusCreated}, nil
}

type idemStatus int

const (
	idemClaimed idemStatus = iota
	idemReplay
	idemInProgress
)

func (s *Service) claimIdempotency(ctx context.Context, tenant, key string) (idemStatus, int, []byte, string, error) {
	now := s.now()
	claimID := randomID("idem_", 12)
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return 0, 0, nil, "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id, key, state, created_at, updated_at, expires_at, claim_id)
		VALUES ($1,$2,'pending',$3,$3,$4,$5) ON CONFLICT (tenant_id, key) DO NOTHING`,
		tenant, key, now, now.Add(s.Config.IdempotencyTTL), claimID)
	if err != nil {
		return 0, 0, nil, "", err
	}
	if tag.RowsAffected() == 1 {
		if err := tx.Commit(ctx); err != nil {
			return 0, 0, nil, "", err
		}
		return idemClaimed, 0, nil, claimID, nil
	}
	var state string
	var created, expires time.Time
	var response []byte
	var status *int
	err = tx.QueryRow(ctx, `SELECT state, created_at, expires_at, response, status_code FROM idempotency_keys
		WHERE tenant_id=$1 AND key=$2 FOR UPDATE`, tenant, key).Scan(&state, &created, &expires, &response, &status)
	if err != nil {
		return 0, 0, nil, "", err
	}
	if state == "done" && expires.After(now) {
		_ = tx.Rollback(ctx)
		code := http.StatusCreated
		if status != nil {
			code = *status
		}
		return idemReplay, code, response, "", nil
	}
	if state == "pending" && now.Sub(created) < s.Config.IdempotencyPendingTimeout {
		_ = tx.Rollback(ctx)
		return idemInProgress, 0, nil, "", nil
	}
	// expired or stale pending: reclaim atomically.
	_, err = tx.Exec(ctx, `UPDATE idempotency_keys SET state='pending', response=NULL, status_code=NULL,
		created_at=$3, updated_at=$3, expires_at=$4, claim_id=$5 WHERE tenant_id=$1 AND key=$2`,
		tenant, key, now, now.Add(s.Config.IdempotencyTTL), claimID)
	if err != nil {
		return 0, 0, nil, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, 0, nil, "", err
	}
	return idemClaimed, 0, nil, claimID, nil
}

// finishIdempotency only updates the row if this request still owns the
// claim (state=pending and claim_id equals the fencing token returned when
// the claim was taken). A slow first request whose claim was reclaimed by a
// newer one therefore cannot clobber the newer response.
func (s *Service) finishIdempotency(ctx context.Context, tenant, key string, status int, response []byte, expire bool, claimID string) error {
	now := s.now()
	if expire {
		_, err := s.Store.Pool.Exec(ctx, `UPDATE idempotency_keys SET state='expired', updated_at=$4
			WHERE tenant_id=$1 AND key=$2 AND state='pending' AND claim_id=$3`, tenant, key, claimID, now)
		return err
	}
	_, err := s.Store.Pool.Exec(ctx, `UPDATE idempotency_keys SET state='done', status_code=$3, response=$4, updated_at=$5, expires_at=$6
		WHERE tenant_id=$1 AND key=$2 AND state='pending' AND claim_id=$7`,
		tenant, key, status, response, now, now.Add(s.Config.IdempotencyTTL), claimID)
	return err
}

func (s *Service) createOnce(ctx context.Context, p store.Principal, req CreateSandboxRequest) (SandboxResponse, error) {
	start := s.now()
	if strings.TrimSpace(req.Template) == "" {
		return SandboxResponse{}, errBadRequest("invalid_request", "template is required")
	}
	tmpl, err := s.Store.GetTemplate(ctx, req.Template)
	if errors.Is(err, store.ErrNotFound) {
		return SandboxResponse{}, errBadRequest("template_not_found", fmt.Sprintf("template %q not found", req.Template))
	}
	if err != nil {
		return SandboxResponse{}, err
	}
	var manifest templateManifest
	if len(tmpl.Manifest) > 0 {
		_ = json.Unmarshal(tmpl.Manifest, &manifest)
	}
	tier := req.Tier
	if tier == "" {
		tier = manifest.Tier
	}
	if tier == "" {
		tier = string(runtime.TierNative)
	}
	if tier != string(runtime.TierNative) {
		return SandboxResponse{}, errBadRequest("invalid_tier", fmt.Sprintf("tier %q is not supported by this worker pool", tier))
	}
	defRes := systemDefaultResources()
	if manifest.Resources.CPUMilli > 0 {
		defRes.CPUMilli = manifest.Resources.CPUMilli
	}
	if manifest.Resources.MemoryBytes > 0 {
		defRes.MemoryBytes = manifest.Resources.MemoryBytes
	}
	if manifest.Resources.PidsLimit > 0 {
		defRes.PidsLimit = manifest.Resources.PidsLimit
	}
	if manifest.Resources.DiskBytes > 0 {
		defRes.DiskBytes = manifest.Resources.DiskBytes
	}
	res := defRes
	if req.Resources != nil {
		if req.Resources.CPUMilli < 0 || req.Resources.MemoryBytes < 0 || req.Resources.PidsLimit < 0 || req.Resources.DiskBytes < 0 {
			return SandboxResponse{}, errBadRequest("invalid_request", "resources must not be negative")
		}
		res.CPUMilli = pickPositive(req.Resources.CPUMilli, defRes.CPUMilli)
		res.MemoryBytes = pickPositive(req.Resources.MemoryBytes, defRes.MemoryBytes)
		res.PidsLimit = pickPositive(req.Resources.PidsLimit, defRes.PidsLimit)
		res.DiskBytes = pickPositive(req.Resources.DiskBytes, defRes.DiskBytes)
	}
	if res.DiskBytes < 16<<20 {
		return SandboxResponse{}, errBadRequest("invalid_request", "resources.disk_bytes must be >= 16MiB")
	}
	net := runtime.NetworkSpec{Mode: runtime.NetworkNone}
	if manifest.Network != nil && manifest.Network.Mode != "" {
		net = *manifest.Network
	}
	if req.Network != nil {
		net = *req.Network
	}
	if net.Mode == "" {
		net.Mode = runtime.NetworkNone
	}
	if net.Mode != runtime.NetworkNone && net.Mode != runtime.NetworkProxy {
		return SandboxResponse{}, errBadRequest("invalid_request", fmt.Sprintf("invalid network mode %q", net.Mode))
	}
	env := map[string]string{}
	for k, v := range manifest.Env {
		env[k] = v
	}
	for k, v := range req.Env {
		env[k] = v
	}
	workdir := req.Workdir
	if workdir == "" {
		workdir = manifest.Workdir
	}
	if workdir == "" {
		workdir = "/workspace"
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if req.TTLSeconds < 0 {
		return SandboxResponse{}, errBadRequest("invalid_request", "ttl_seconds must not be negative")
	}
	if ttl == 0 {
		ttl = s.Config.DefaultTTL
	}
	id := randomID("sb_", 8)
	now := s.now()
	expiresAt := now.Add(ttl)
	spec := runtime.Spec{
		ID: id, Tenant: p.TenantID, Template: req.Template, Tier: runtime.Tier(tier),
		Resources: res, Network: net, Env: env, Workdir: workdir, TTL: ttl,
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return SandboxResponse{}, err
	}

	// --- admission transaction: reservation + placement + sandbox + lease ---
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return SandboxResponse{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "quota:"+p.TenantID); err != nil {
		return SandboxResponse{}, err
	}
	if err := s.checkQuotaTx(ctx, tx, p.TenantID, res); err != nil {
		return SandboxResponse{}, err
	}
	// No separate quota reservation row is inserted: the sandbox row is
	// created in this same transaction with state='creating', and quota
	// admission counts active sandboxes (including creating). A reservation
	// row here would double-count every in-flight create until it finalized.
	reservationID := ""
	sel, err := scheduler.SelectFromDB(ctx, tx, req.Template, res, now)
	if err != nil {
		if errors.Is(err, scheduler.ErrNoCapacity) {
			return SandboxResponse{}, &APIError{Status: http.StatusServiceUnavailable, Code: "no_capacity", Message: "no worker with capacity and template available", RetryAfter: 1}
		}
		return SandboxResponse{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sandboxes (id, tenant_id, template, tier, state, worker_id, spec, created_at, updated_at, expires_at)
		VALUES ($1,$2,$3,$4,'creating',$5,$6,$7,$7,$8)`,
		id, p.TenantID, req.Template, tier, sel.WorkerID, specJSON, now, expiresAt); err != nil {
		return SandboxResponse{}, err
	}
	const initialEpoch int64 = 1
	if _, err := tx.Exec(ctx, `INSERT INTO leases (sandbox_id, worker_id, epoch, expires_at, renewed_at) VALUES ($1,$2,$3,$4,$5)`,
		id, sel.WorkerID, initialEpoch, now.Add(s.Config.LeaseTTL), now); err != nil {
		return SandboxResponse{}, err
	}
	if err := store.InsertAudit(ctx, tx, p.TenantID, id, "sandbox_requested", "api:"+p.KeyID, map[string]any{"template": req.Template, "worker_id": sel.WorkerID}); err != nil {
		return SandboxResponse{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return SandboxResponse{}, err
	}

	// --- worker RPC outside the transaction ---
	internalTok, _, err := s.IssueInternalToken(sel.WorkerID)
	if err != nil {
		s.failCreate(ctx, id, p.TenantID, req.Template, reservationID, initialEpoch, err)
		return SandboxResponse{}, &APIError{Status: http.StatusInternalServerError, Code: "internal_error", Message: err.Error()}
	}
	wctx, cancel := context.WithTimeout(ctx, s.Config.WorkerCallTimeout)
	err = s.WorkerClient.CreateSandbox(wctx, sel.Endpoint, internalTok, execsvc.WorkerCreateRequest{SandboxID: id, Epoch: initialEpoch, Spec: spec})
	cancel()
	if err != nil {
		s.failCreate(ctx, id, p.TenantID, req.Template, reservationID, initialEpoch, err)
		return SandboxResponse{}, &APIError{Status: http.StatusBadGateway, Code: "worker_create_failed", Message: err.Error()}
	}

	// --- finalize: creating -> ready, release reservation, audit ---
	ftx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return SandboxResponse{}, err
	}
	defer func() { _ = ftx.Rollback(ctx) }()
	// Reconcile may observe the worker-created sandbox and self-heal creating ->
	// ready concurrently with this finalize; accept an already-ready row.
	tag, err := ftx.Exec(ctx, `UPDATE sandboxes SET state='ready', updated_at=now() WHERE id=$1 AND state IN ('creating','ready')`, id)
	if err != nil {
		return SandboxResponse{}, err
	}
	if tag.RowsAffected() != 1 {
		return SandboxResponse{}, errConflict("sandbox_state_conflict", "sandbox was modified concurrently during creation")
	}
	if _, err := ftx.Exec(ctx, `DELETE FROM quota_reservations WHERE id=$1`, reservationID); err != nil {
		return SandboxResponse{}, err
	}
	if err := store.InsertAudit(ctx, ftx, p.TenantID, id, "sandbox_created", "api:"+p.KeyID, map[string]any{"template": req.Template, "worker_id": sel.WorkerID, "warm": sel.HasWarm}); err != nil {
		return SandboxResponse{}, err
	}
	if err := ftx.Commit(ctx); err != nil {
		return SandboxResponse{}, err
	}

	elapsed := s.now().Sub(start)
	mode := "cold"
	if sel.HasWarm {
		mode = "warm"
	}
	s.Metrics.Inc("airlock_sandbox_create_total", "Sandbox create attempts", obsLabels("template", req.Template, "result", "success"))
	s.Metrics.Observe("airlock_sandbox_create_seconds", "Sandbox create duration", obsLabels("template", req.Template, "mode", mode), elapsed.Seconds())
	s.Metrics.Set("airlock_warm_claim_total", "Warm claims", obsLabels("template", req.Template, "hit", boolStr(sel.HasWarm)), 1)

	sandboxTok, _, err := s.IssueSandboxTokenFor(p.TenantID, id, "api:"+p.KeyID)
	if err != nil {
		return SandboxResponse{}, err
	}
	return SandboxResponse{
		ID: id, State: "ready", ExecURL: s.execURL(sel.Endpoint, id),
		SandboxToken: sandboxTok, ExpiresAt: expiresAt, WorkerID: sel.WorkerID, Template: req.Template,
	}, nil
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func (s *Service) failCreate(ctx context.Context, id, tenantID, template, reservationID string, epoch int64, cause error) {
	ctx, cancel := cleanupCtx(ctx)
	defer cancel()
	s.Metrics.Inc("airlock_sandbox_create_total", "Sandbox create attempts", obsLabels("template", template, "result", "error"))
	tx, err := s.Store.Pool.Begin(ctx)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, _ = tx.Exec(ctx, `UPDATE sandboxes SET state='failed', exit_reason='worker_create_failed', updated_at=now() WHERE id=$1 AND state='creating'`, id)
	_, _ = tx.Exec(ctx, `DELETE FROM leases WHERE sandbox_id=$1 AND epoch=$2`, id, epoch)
	_, _ = tx.Exec(ctx, `DELETE FROM quota_reservations WHERE id=$1`, reservationID)
	_ = store.InsertAudit(ctx, tx, tenantID, id, "sandbox_create_failed", "control", map[string]any{"error": cause.Error()})
	_ = tx.Commit(ctx)
}

func (s *Service) checkQuotaTx(ctx context.Context, tx pgx.Tx, tenantID string, res runtime.Resources) error {
	return s.checkQuotaTxCount(ctx, tx, tenantID, res, 1)
}

func (s *Service) checkQuotaTxCount(ctx context.Context, tx pgx.Tx, tenantID string, res runtime.Resources, count int64) error {
	if count < 1 {
		count = 1
	}
	quotas := store.DefaultQuotas()
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT quotas FROM tenant_quotas WHERE tenant_id=$1`, tenantID).Scan(&raw)
	if err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &quotas); err != nil {
			return fmt.Errorf("invalid tenant quotas: %w", err)
		}
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var activeCount, activeCPU, activeMem int64
	if err := tx.QueryRow(ctx, `SELECT count(*),
		COALESCE(SUM(COALESCE((spec->'resources'->>'cpu_milli')::bigint,0)),0),
		COALESCE(SUM(COALESCE((spec->'resources'->>'memory_bytes')::bigint,0)),0)
		FROM sandboxes WHERE tenant_id=$1 AND state IN ('creating','ready','running','stopping')`, tenantID).
		Scan(&activeCount, &activeCPU, &activeMem); err != nil {
		return err
	}
	var resCount, resCPU, resMem int64
	if err := tx.QueryRow(ctx, `SELECT
		COALESCE(SUM(COALESCE((dimensions->>'sandboxes')::bigint,0)),0),
		COALESCE(SUM(COALESCE((dimensions->>'vcpu_milli')::bigint,0)),0),
		COALESCE(SUM(COALESCE((dimensions->>'memory_bytes')::bigint,0)),0)
		FROM quota_reservations WHERE tenant_id=$1 AND expires_at > now()`, tenantID).
		Scan(&resCount, &resCPU, &resMem); err != nil {
		return err
	}
	check := func(dim string, used, reserved, requested, limit int64) error {
		if used+reserved+requested > limit {
			return &APIError{
				Status: http.StatusTooManyRequests, Code: "quota_exceeded", RetryAfter: 1,
				Message: fmt.Sprintf("quota exceeded for %s: limit %d, used %d, reserved %d, requested %d", dim, limit, used, reserved, requested),
				Details: map[string]any{"dimension": dim, "limit": limit, "used": used, "reserved": reserved, "requested": requested},
			}
		}
		return nil
	}
	if err := check("max_sandboxes", activeCount, resCount, count, quotas.MaxSandboxes); err != nil {
		return err
	}
	if err := check("max_vcpu_milli", activeCPU, resCPU, res.CPUMilli*count, quotas.MaxVCPUMilli); err != nil {
		return err
	}
	if err := check("max_memory_bytes", activeMem, resMem, res.MemoryBytes*count, quotas.MaxMemoryBytes); err != nil {
		return err
	}
	return nil
}

// --- Get / List / Token ---

type SandboxUsage struct {
	ExecCount       int64 `json:"exec_count"`
	CPUUsec         int64 `json:"cpu_usec"`
	PeakMemoryBytes int64 `json:"peak_memory_bytes"`
}

type SandboxDetail struct {
	ID          string          `json:"id"`
	TenantID    string          `json:"tenant_id"`
	Template    string          `json:"template"`
	Tier        string          `json:"tier"`
	State       string          `json:"state"`
	WorkerID    string          `json:"worker_id,omitempty"`
	Epoch       int64           `json:"epoch,omitempty"`
	Spec        json.RawMessage `json:"spec,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
	ExpiresAt   *time.Time      `json:"expires_at,omitempty"`
	DestroyedAt *time.Time      `json:"destroyed_at,omitempty"`
	ExitReason  string          `json:"exit_reason,omitempty"`
	Usage       SandboxUsage    `json:"usage"`
}

const sandboxDetailSelect = `SELECT s.id, s.tenant_id, s.template, s.tier, s.state, COALESCE(s.worker_id,''),
	COALESCE(l.epoch,0), s.spec, s.created_at, s.updated_at, s.expires_at, s.destroyed_at, COALESCE(s.exit_reason,'')
	FROM sandboxes s LEFT JOIN leases l ON l.sandbox_id = s.id`

func scanSandboxDetail(row pgx.Row) (SandboxDetail, error) {
	var d SandboxDetail
	err := row.Scan(&d.ID, &d.TenantID, &d.Template, &d.Tier, &d.State, &d.WorkerID,
		&d.Epoch, &d.Spec, &d.CreatedAt, &d.UpdatedAt, &d.ExpiresAt, &d.DestroyedAt, &d.ExitReason)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, errNotFound("sandbox_not_found", "sandbox not found")
	}
	return d, err
}

func (s *Service) fillSandboxUsage(ctx context.Context, d *SandboxDetail) {
	_ = s.Store.Pool.QueryRow(ctx, `SELECT count(*),
		COALESCE(SUM(COALESCE((usage->>'cpu_usec')::bigint,0)),0),
		COALESCE(MAX(COALESCE((usage->>'maxrss_bytes')::bigint,0)),0)
		FROM execs WHERE sandbox_id=$1`, d.ID).Scan(&d.Usage.ExecCount, &d.Usage.CPUUsec, &d.Usage.PeakMemoryBytes)
}

// GetSandbox returns one tenant-scoped sandbox.
func (s *Service) GetSandbox(ctx context.Context, tenantID, id string) (SandboxDetail, error) {
	d, err := scanSandboxDetail(s.Store.Pool.QueryRow(ctx, sandboxDetailSelect+` WHERE s.id=$1 AND s.tenant_id=$2`, id, tenantID))
	if err != nil {
		return SandboxDetail{}, err
	}
	s.fillSandboxUsage(ctx, &d)
	return d, nil
}

// ListSandboxesResponse is GET /v1/sandboxes.
type ListSandboxesResponse struct {
	Sandboxes  []SandboxDetail `json:"sandboxes"`
	NextCursor string          `json:"next_cursor,omitempty"`
}

func encodeCursor(t time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(t.UTC().Format(time.RFC3339Nano) + "|" + id))
}

func decodeCursor(c string) (time.Time, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return time.Time{}, "", err
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 {
		return time.Time{}, "", errors.New("invalid cursor")
	}
	t, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return time.Time{}, "", err
	}
	return t, parts[1], nil
}

// ListSandboxes lists a tenant's sandboxes with cursor pagination.
func (s *Service) ListSandboxes(ctx context.Context, tenantID, state, template, cursor string, limit int) (ListSandboxesResponse, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	args := []any{tenantID}
	q := sandboxDetailSelect + ` WHERE s.tenant_id=$1`
	if state != "" {
		args = append(args, state)
		q += fmt.Sprintf(" AND s.state=$%d", len(args))
	}
	if template != "" {
		args = append(args, template)
		q += fmt.Sprintf(" AND s.template=$%d", len(args))
	}
	if cursor != "" {
		ct, cid, err := decodeCursor(cursor)
		if err != nil {
			return ListSandboxesResponse{}, errBadRequest("invalid_cursor", "invalid pagination cursor")
		}
		args = append(args, ct, cid)
		q += fmt.Sprintf(" AND (s.created_at, s.id) < ($%d, $%d)", len(args)-1, len(args))
	}
	args = append(args, limit+1)
	q += fmt.Sprintf(" ORDER BY s.created_at DESC, s.id DESC LIMIT $%d", len(args))
	rows, err := s.Store.Pool.Query(ctx, q, args...)
	if err != nil {
		return ListSandboxesResponse{}, err
	}
	defer rows.Close()
	out := ListSandboxesResponse{Sandboxes: []SandboxDetail{}}
	for rows.Next() {
		d, err := scanSandboxDetail(rows)
		if err != nil {
			return ListSandboxesResponse{}, err
		}
		out.Sandboxes = append(out.Sandboxes, d)
	}
	if err := rows.Err(); err != nil {
		return ListSandboxesResponse{}, err
	}
	if len(out.Sandboxes) > limit {
		out.Sandboxes = out.Sandboxes[:limit]
		last := out.Sandboxes[len(out.Sandboxes)-1]
		out.NextCursor = encodeCursor(last.CreatedAt, last.ID)
	}
	return out, nil
}

// FileProxyTarget returns the worker base URL and a freshly signed sandbox
// token for proxying CP /v1/sandboxes/{id}/files requests to the worker.
func (s *Service) FileProxyTarget(ctx context.Context, p store.Principal, id string) (string, string, error) {
	var state, endpoint string
	err := s.Store.Pool.QueryRow(ctx, `SELECT s.state, COALESCE(w.endpoint,'')
		FROM sandboxes s LEFT JOIN workers w ON w.id=s.worker_id WHERE s.id=$1 AND s.tenant_id=$2`, id, p.TenantID).
		Scan(&state, &endpoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", errNotFound("sandbox_not_found", "sandbox not found")
	}
	if err != nil {
		return "", "", err
	}
	if state != "ready" && state != "running" {
		return "", "", errConflict("sandbox_not_active", fmt.Sprintf("sandbox state %q cannot access files", state))
	}
	if endpoint == "" {
		return "", "", &APIError{Status: http.StatusServiceUnavailable, Code: "worker_unavailable", Message: "sandbox worker endpoint unavailable"}
	}
	tok, _, err := s.IssueSandboxTokenFor(p.TenantID, id, "api:"+p.KeyID)
	if err != nil {
		return "", "", err
	}
	return strings.TrimRight(endpoint, "/"), tok, nil
}

// TokenResponse is POST /v1/sandboxes/{id}/token.
type TokenResponse struct {
	SandboxToken string    `json:"sandbox_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	ExecURL      string    `json:"exec_url"`
}

// IssueToken renews a sandbox token for a live sandbox without a requester
// principal; a service subject is used so four-eyes checks stay meaningful.
func (s *Service) IssueToken(ctx context.Context, tenantID, id string) (TokenResponse, error) {
	return s.issueToken(ctx, tenantID, id, defaultSandboxSubject)
}

// IssueTokenFor renews a sandbox token carrying the requesting API key.
func (s *Service) IssueTokenFor(ctx context.Context, p store.Principal, id string) (TokenResponse, error) {
	return s.issueToken(ctx, p.TenantID, id, "api:"+p.KeyID)
}

func (s *Service) issueToken(ctx context.Context, tenantID, id, subject string) (TokenResponse, error) {
	var state, workerID, endpoint string
	err := s.Store.Pool.QueryRow(ctx, `SELECT s.state, COALESCE(s.worker_id,''), COALESCE(w.endpoint,'')
		FROM sandboxes s LEFT JOIN workers w ON w.id=s.worker_id WHERE s.id=$1 AND s.tenant_id=$2`, id, tenantID).
		Scan(&state, &workerID, &endpoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return TokenResponse{}, errNotFound("sandbox_not_found", "sandbox not found")
	}
	if err != nil {
		return TokenResponse{}, err
	}
	if state != "ready" && state != "running" {
		return TokenResponse{}, errConflict("sandbox_not_active", fmt.Sprintf("sandbox state %q cannot issue tokens", state))
	}
	if endpoint == "" {
		return TokenResponse{}, &APIError{Status: http.StatusServiceUnavailable, Code: "worker_unavailable", Message: "sandbox worker endpoint unavailable"}
	}
	if subject == "" {
		subject = defaultSandboxSubject
	}
	tok, exp, err := s.IssueSandboxTokenFor(tenantID, id, subject)
	if err != nil {
		return TokenResponse{}, err
	}
	return TokenResponse{SandboxToken: tok, ExpiresAt: exp, ExecURL: s.execURL(endpoint, id)}, nil
}
