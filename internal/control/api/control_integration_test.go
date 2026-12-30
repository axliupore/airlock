//go:build integration

package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	controlegress "github.com/axliupore/airlock/internal/control/egress"
	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/service"
	"github.com/axliupore/airlock/internal/control/token"
	pegress "github.com/axliupore/airlock/internal/egress"
	rootstore "github.com/axliupore/airlock/internal/store"
)

func TestAuthErrorsTemplatesAndTenantIsolation(t *testing.T) {
	env := newTestEnv(t)
	keyT2 := seedTenantKey(t, env.st, "t2", []string{"sandbox:rw"})
	keyReadOnly := seedTenantKey(t, env.st, "t3", []string{"audit:read"})

	// Health + X-Request-Id propagation.
	status, hdr, body := doReq(t, http.MethodGet, env.api.URL+"/healthz", nil)
	if status != 200 || hdr.Get("X-Request-Id") == "" {
		t.Fatalf("healthz status=%d headers=%v", status, hdr)
	}
	status, hdr, _ = doReq(t, http.MethodGet, env.api.URL+"/healthz", nil, withHeader("X-Request-Id", "req-fixed-123"))
	if status != 200 || hdr.Get("X-Request-Id") != "req-fixed-123" {
		t.Fatalf("request id not echoed: %v", hdr)
	}

	// Missing/invalid API key -> 401 error body with code/message/request_id.
	status, hdr, body = doReq(t, http.MethodGet, env.api.URL+"/v1/templates", nil)
	if status != 401 {
		t.Fatalf("templates no auth status=%d body=%s", status, body)
	}
	code, msg, rid, _ := decodeError(t, body)
	if code != "unauthorized" || msg == "" || rid == "" || rid != hdr.Get("X-Request-Id") {
		t.Fatalf("error body mismatch: code=%q msg=%q rid=%q header=%q", code, msg, rid, hdr.Get("X-Request-Id"))
	}
	status, _, _ = doReq(t, http.MethodGet, env.api.URL+"/v1/templates", nil, authKey("ak_invalid"))
	if status != 401 {
		t.Errorf("invalid key status=%d", status)
	}

	// Templates list.
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/templates", nil, authKey(env.apiKey))
	if status != 200 || !strings.Contains(string(body), `"python"`) {
		t.Fatalf("templates status=%d body=%s", status, body)
	}

	// Scope enforcement.
	status, _, body = createSandbox(t, env, keyReadOnly, map[string]any{"template": "python"})
	if status != 403 {
		t.Fatalf("read-only create status=%d body=%s", status, body)
	}
	if code, _, _, _ := decodeError(t, body); code != "insufficient_scope" {
		t.Errorf("code=%q want insufficient_scope", code)
	}

	// Create sandbox as t1.
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python", "ttl_seconds": 120})
	if status != 201 {
		t.Fatalf("create status=%d body=%s", status, body)
	}
	sb := decodeSandboxResp(t, body)
	if sb.ID == "" || sb.State != "ready" || sb.SandboxToken == "" || sb.ExecURL == "" || sb.WorkerID != "w1" {
		t.Fatalf("bad create response: %+v", sb)
	}

	// Tenant t2 cannot see/get/delete t1's sandbox.
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes/"+sb.ID, nil, authKey(keyT2))
	if status != 404 {
		t.Fatalf("cross-tenant GET status=%d body=%s", status, body)
	}
	status, _, body = doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+sb.ID, nil, authKey(keyT2))
	if status != 404 {
		t.Fatalf("cross-tenant DELETE status=%d body=%s", status, body)
	}
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes", nil, authKey(keyT2))
	if status != 200 || strings.Contains(string(body), sb.ID) {
		t.Fatalf("cross-tenant list leaked: status=%d body=%s", status, body)
	}
	// t1 still sees it.
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes/"+sb.ID, nil, authKey(env.apiKey))
	if status != 200 || !strings.Contains(string(body), sb.ID) {
		t.Fatalf("owner GET status=%d body=%s", status, body)
	}
	// Unknown remote API route is JSON 404.
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/nope", nil, authKey(env.apiKey))
	if status != 404 {
		t.Errorf("unknown route status=%d", status)
	}
}

func TestCreateGetListTokenDeleteAndAudit(t *testing.T) {
	env := newTestEnv(t)
	// Create 3 sandboxes for pagination.
	ids := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		status, _, body := createSandbox(t, env, env.apiKey, map[string]any{
			"template":  "python",
			"resources": map[string]any{"cpu_milli": 500, "memory_bytes": 128 << 20, "pids_limit": 32, "disk_bytes": 32 << 20},
			"env":       map[string]string{"FOO": "bar"},
		})
		if status != 201 {
			t.Fatalf("create %d status=%d body=%s", i, status, body)
		}
		resp := decodeSandboxResp(t, body)
		ids = append(ids, resp.ID)
	}
	if env.fake.createCount() != 3 {
		t.Fatalf("fake worker creates=%d, want 3", env.fake.createCount())
	}
	env.fake.mu.Lock()
	firstCreate := env.fake.creates[0]
	env.fake.mu.Unlock()
	if firstCreate.Epoch != 1 || firstCreate.Spec.Resources.CPUMilli != 500 || firstCreate.Spec.Env["FOO"] != "bar" || firstCreate.Spec.Tenant != "t1" {
		t.Errorf("worker create request mismatch: %+v", firstCreate)
	}

	// GET detail.
	status, _, body := doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes/"+ids[0], nil, authKey(env.apiKey))
	if status != 200 {
		t.Fatalf("GET status=%d body=%s", status, body)
	}
	var detail service.SandboxDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.ID != ids[0] || detail.State != "ready" || detail.WorkerID != "w1" || detail.Epoch != 1 || detail.ExpiresAt == nil || !detail.ExpiresAt.After(time.Now()) {
		t.Errorf("detail mismatch: %+v", detail)
	}

	// List pagination (limit=2).
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes?limit=2", nil, authKey(env.apiKey))
	if status != 200 {
		t.Fatalf("list status=%d body=%s", status, body)
	}
	var page1 service.ListSandboxesResponse
	_ = json.Unmarshal(body, &page1)
	if len(page1.Sandboxes) != 2 || page1.NextCursor == "" {
		t.Fatalf("page1=%+v body=%s", page1, body)
	}
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes?limit=2&cursor="+page1.NextCursor, nil, authKey(env.apiKey))
	if status != 200 {
		t.Fatalf("list page2 status=%d body=%s", status, body)
	}
	var page2 service.ListSandboxesResponse
	_ = json.Unmarshal(body, &page2)
	if len(page2.Sandboxes) != 1 || page2.NextCursor != "" {
		t.Fatalf("page2=%+v", page2)
	}
	seen := map[string]bool{}
	for _, s := range append(page1.Sandboxes, page2.Sandboxes...) {
		seen[s.ID] = true
	}
	for _, id := range ids {
		if !seen[id] {
			t.Errorf("pagination missed %s", id)
		}
	}
	// Filter state/template.
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes?state=ready&template=python", nil, authKey(env.apiKey))
	if status != 200 || strings.Contains(string(body), `"next_cursor"`) {
		t.Fatalf("filtered list status=%d body=%s", status, body)
	}
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes?state=stopped", nil, authKey(env.apiKey))
	if status != 200 || !strings.Contains(string(body), `"sandboxes":[]`) {
		t.Fatalf("stopped filter status=%d body=%s", status, body)
	}
	// Invalid cursor -> 400.
	status, _, _ = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes?cursor=notbase64!!", nil, authKey(env.apiKey))
	if status != 400 {
		t.Errorf("invalid cursor status=%d", status)
	}

	// Token renewal: new token verifies and has expected claims.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes/"+ids[0]+"/token", nil, authKey(env.apiKey))
	if status != 200 {
		t.Fatalf("token renew status=%d body=%s", status, body)
	}
	var tokResp service.TokenResponse
	_ = json.Unmarshal(body, &tokResp)
	claims, err := env.signer.Verifier().Verify(tokResp.SandboxToken)
	if err != nil || claims.Type != token.TypeSandbox || claims.Tenant != "t1" || claims.SandboxID != ids[0] || !claims.HasScope(token.ScopeExec) || claims.ExpiresAt <= time.Now().Unix() || !strings.HasSuffix(tokResp.ExecURL, "/v1/sandboxes/"+ids[0]+"/exec") {
		t.Fatalf("sandbox token bad: %+v err=%v", claims, err)
	}
	status, _, _ = doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes/sb_missing/token", nil, authKey(env.apiKey))
	if status != 404 {
		t.Errorf("token missing status=%d", status)
	}

	// Heartbeat renews only matching (sandbox_id, epoch) leases.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/heartbeat", execsvc.HeartbeatRequest{
		Warm: map[string]int{"python": 1}, SandboxIDsWithEpoch: map[string]int64{ids[0]: 1},
	}, authKey(env.workerTok))
	if status != 200 || !strings.Contains(string(body), ids[0]) {
		t.Fatalf("heartbeat renew status=%d body=%s", status, body)
	}
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/heartbeat", execsvc.HeartbeatRequest{
		SandboxIDsWithEpoch: map[string]int64{ids[0]: 999},
	}, authKey(env.workerTok))
	if status != 200 || strings.Contains(string(body), ids[0]) {
		t.Fatalf("heartbeat wrong epoch renewed unexpectedly: status=%d body=%s", status, body)
	}

	// DELETE idempotent + epoch passed to worker.
	status, _, body = doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+ids[0], nil, authKey(env.apiKey))
	if status != 200 {
		t.Fatalf("DELETE status=%d body=%s", status, body)
	}
	var del service.DeleteSandboxResponse
	_ = json.Unmarshal(body, &del)
	if del.State != "stopped" {
		t.Fatalf("delete resp=%+v", del)
	}
	delCalls := env.fake.deleteCalls()
	if len(delCalls) != 1 || delCalls[0].ID != ids[0] || delCalls[0].Epoch != 1 {
		t.Fatalf("fake delete calls=%+v", delCalls)
	}
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes/"+ids[0], nil, authKey(env.apiKey))
	_ = json.Unmarshal(body, &detail)
	if status != 200 || detail.State != "stopped" || detail.DestroyedAt == nil || detail.ExitReason != "user" {
		t.Fatalf("detail after delete: status=%d %+v", status, detail)
	}
	// Second DELETE is idempotent and does not call worker again.
	status, _, body = doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+ids[0], nil, authKey(env.apiKey))
	if status != 200 || len(env.fake.deleteCalls()) != 1 {
		t.Fatalf("second DELETE status=%d calls=%d", status, len(env.fake.deleteCalls()))
	}
	// Token on stopped sandbox -> 409.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes/"+ids[0]+"/token", nil, authKey(env.apiKey))
	if status != 409 || !strings.Contains(string(body), "sandbox_not_active") {
		t.Fatalf("token stopped status=%d body=%s", status, body)
	}

	// Audit events written with expected kinds; audit table is append-only.
	rows, err := env.st.Pool.Query(context.Background(), `SELECT kind FROM audit_events WHERE sandbox_id=$1 ORDER BY id`, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	kinds := []string{}
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		kinds = append(kinds, k)
	}
	rows.Close()
	joined := strings.Join(kinds, ",")
	for _, want := range []string{"sandbox_requested", "sandbox_created", "sandbox_destroyed"} {
		if !strings.Contains(joined, want) {
			t.Errorf("audit kinds %v missing %s", kinds, want)
		}
	}
	if _, err := env.st.Pool.Exec(context.Background(), `UPDATE audit_events SET kind='tampered' WHERE sandbox_id=$1`, ids[0]); err == nil {
		t.Error("audit_events UPDATE succeeded; append-only trigger missing")
	}
	if _, err := env.st.Pool.Exec(context.Background(), `DELETE FROM audit_events WHERE sandbox_id=$1`, ids[0]); err == nil {
		t.Error("audit_events DELETE succeeded; append-only trigger missing")
	}
}

func TestIdempotencySerialConcurrentAndReap(t *testing.T) {
	env := newTestEnv(t)
	// Serial retry returns same response and does not create a second sandbox.
	status, _, body1 := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"}, map[string]string{"Idempotency-Key": "k-serial"})
	if status != 201 {
		t.Fatalf("first create status=%d body=%s", status, body1)
	}
	r1 := decodeSandboxResp(t, body1)
	status, _, body2 := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"}, map[string]string{"Idempotency-Key": "k-serial"})
	if status != 201 {
		t.Fatalf("replay status=%d body=%s", status, body2)
	}
	r2 := decodeSandboxResp(t, body2)
	if r1.ID != r2.ID || env.fake.createCount() != 1 {
		t.Fatalf("idempotent replay created duplicate: r1=%+v r2=%+v creates=%d", r1, r2, env.fake.createCount())
	}

	// Concurrent duplicate: while first request holds pending, second gets 409 + Retry-After.
	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	env.fake.set(func(f *fakeWorker) { f.gate = gate; f.started = started })
	defer env.fake.set(func(f *fakeWorker) { f.gate = nil; f.started = nil })
	type resp struct {
		status int
		hdr    http.Header
		body   []byte
		err    error
	}
	ch1 := make(chan resp, 1)
	go func() {
		s, h, b, err := doReqErr(http.MethodPost, env.api.URL+"/v1/sandboxes", map[string]any{"template": "python"}, authKey(env.apiKey), withHeader("Idempotency-Key", "k-conc"))
		ch1 <- resp{s, h, b, err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first create did not reach worker")
	}
	status, hdr, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"}, map[string]string{"Idempotency-Key": "k-conc"})
	if status != 409 {
		t.Fatalf("concurrent duplicate status=%d body=%s, want 409", status, body)
	}
	if code, _, _, _ := decodeError(t, body); code != "idempotency_in_progress" {
		t.Errorf("code=%q want idempotency_in_progress", code)
	}
	if hdr.Get("Retry-After") == "" {
		t.Error("409 missing Retry-After header")
	}
	close(gate)
	first := <-ch1
	if first.err != nil || first.status != 201 {
		t.Fatalf("first request status=%d err=%v body=%s", first.status, first.err, first.body)
	}
	firstResp := decodeSandboxResp(t, first.body)
	if env.fake.createCount() != 2 {
		t.Fatalf("creates after concurrent test=%d, want 2", env.fake.createCount())
	}
	env.fake.set(func(f *fakeWorker) { f.gate = nil; f.started = nil })
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"}, map[string]string{"Idempotency-Key": "k-conc"})
	if status != 201 {
		t.Fatalf("post-completion replay status=%d body=%s", status, body)
	}
	if decodeSandboxResp(t, body).ID != firstResp.ID {
		t.Errorf("replay after completion returned different sandbox")
	}

	// Pending older than 30s is reclaimed lazily and by Reap.
	ctx := context.Background()
	old := time.Now().Add(-40 * time.Second)
	if _, err := env.st.Pool.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id,key,state,created_at,updated_at,expires_at) VALUES ($1,'k-stale','pending',$2,$2,$3)`,
		"t1", old, time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"}, map[string]string{"Idempotency-Key": "k-stale"})
	if status != 201 {
		t.Fatalf("stale pending key should be reclaimable: status=%d body=%s", status, body)
	}
	if _, err := env.st.Pool.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id,key,state,created_at,updated_at,expires_at) VALUES ($1,'k-reap','pending',$2,$2,$3)`,
		"t1", old, time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	rep, err := env.svc.Reap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.IdempotencyExpired < 1 {
		t.Errorf("reap idempotency expired=%d, want >=1", rep.IdempotencyExpired)
	}
	var state string
	if err := env.st.Pool.QueryRow(ctx, `SELECT state FROM idempotency_keys WHERE tenant_id='t1' AND key='k-reap'`).Scan(&state); err != nil || state != "expired" {
		t.Fatalf("k-reap state=%q err=%v, want expired", state, err)
	}
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"}, map[string]string{"Idempotency-Key": "k-reap"})
	if status != 201 {
		t.Fatalf("expired key retry status=%d body=%s", status, body)
	}
}

func setQuotas(t *testing.T, env *testEnv, tenant string, q map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(q)
	_, err := env.st.Pool.Exec(context.Background(), `INSERT INTO tenant_quotas (tenant_id, quotas, updated_at) VALUES ($1,$2,now())
		ON CONFLICT (tenant_id) DO UPDATE SET quotas=EXCLUDED.quotas, updated_at=now()`, tenant, raw)
	if err != nil {
		t.Fatal(err)
	}
}

func TestQuotaAdmissionConcurrentAndRelease(t *testing.T) {
	env := newTestEnv(t)
	setQuotas(t, env, "t1", map[string]any{"max_sandboxes": 1, "max_vcpu_milli": 2000, "max_memory_bytes": 1 << 30})
	ctx := context.Background()

	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 201 {
		t.Fatalf("create1 status=%d body=%s", status, body)
	}
	sb1 := decodeSandboxResp(t, body)
	status, hdr, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 429 {
		t.Fatalf("quota exceeded status=%d body=%s, want 429", status, body)
	}
	code, msg, _, details := decodeError(t, body)
	if code != "quota_exceeded" || !strings.Contains(msg, "max_sandboxes") || details["dimension"] != "max_sandboxes" || hdr.Get("Retry-After") == "" {
		t.Fatalf("quota error mismatch: code=%q msg=%q details=%v retry=%q", code, msg, details, hdr.Get("Retry-After"))
	}
	// Delete releases quota.
	status, _, _ = doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+sb1.ID, nil, authKey(env.apiKey))
	if status != 200 {
		t.Fatalf("delete status=%d", status)
	}
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 201 {
		t.Fatalf("create after release status=%d body=%s", status, body)
	}
	sb2 := decodeSandboxResp(t, body)
	_, _, _ = doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+sb2.ID, nil, authKey(env.apiKey))

	// Concurrent creates do not oversell max_sandboxes=1.
	beforeCreates := env.fake.createCount()
	const workers = 5
	var wg sync.WaitGroup
	statuses := make(chan int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, _, _, err := doReqErr(http.MethodPost, env.api.URL+"/v1/sandboxes", map[string]any{"template": "python"}, authKey(env.apiKey))
			if err != nil {
				statuses <- -1
				return
			}
			statuses <- s
		}(i)
	}
	wg.Wait()
	close(statuses)
	okCount, quotaCount := 0, 0
	for s := range statuses {
		switch s {
		case 201:
			okCount++
		case 429:
			quotaCount++
		}
	}
	if okCount != 1 || quotaCount != workers-1 {
		t.Fatalf("concurrent quota results: 201=%d 429=%d (want 1/%d)", okCount, quotaCount, workers-1)
	}
	if got := env.fake.createCount() - beforeCreates; got != 1 {
		t.Errorf("worker create calls=%d, want 1", got)
	}
	// cleanup active sandbox
	var activeID string
	_ = env.st.Pool.QueryRow(ctx, `SELECT id FROM sandboxes WHERE tenant_id='t1' AND state IN ('ready','running','creating') LIMIT 1`).Scan(&activeID)
	if activeID != "" {
		_, _ = env.st.Pool.Exec(ctx, `DELETE FROM sandboxes WHERE id=$1`, activeID) // test cleanup: leases cascade, quota state-based
	}

	// No-capacity failure releases reservation (rollback).
	_, _ = env.st.Pool.Exec(ctx, `UPDATE workers SET state='offline' WHERE id='w1'`)
	status, hdr, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 503 || !strings.Contains(string(body), "no_capacity") || hdr.Get("Retry-After") == "" {
		t.Fatalf("no capacity status=%d hdr=%q body=%s", status, hdr, body)
	}
	var resCount int
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM quota_reservations WHERE tenant_id='t1'`).Scan(&resCount)
	if resCount != 0 {
		t.Errorf("quota reservations leaked after no_capacity: %d", resCount)
	}
	// worker back online via heartbeat.
	status, _, _ = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/heartbeat", execsvc.HeartbeatRequest{Warm: map[string]int{"python": 1}}, authKey(env.workerTok))
	if status != 200 {
		t.Fatalf("heartbeat restore status=%d", status)
	}

	// Worker create failure releases reservation and marks failed.
	env.fake.set(func(f *fakeWorker) { f.fail = true })
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 502 || !strings.Contains(string(body), "worker_create_failed") {
		t.Fatalf("worker fail status=%d body=%s", status, body)
	}
	env.fake.set(func(f *fakeWorker) { f.fail = false })
	var failedState, exitReason string
	err := env.st.Pool.QueryRow(ctx, `SELECT state, COALESCE(exit_reason,'') FROM sandboxes WHERE tenant_id='t1' ORDER BY created_at DESC LIMIT 1`).Scan(&failedState, &exitReason)
	if err != nil || failedState != "failed" || exitReason != "worker_create_failed" {
		t.Fatalf("failed sandbox state=%q reason=%q err=%v", failedState, exitReason, err)
	}
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM quota_reservations WHERE tenant_id='t1'`).Scan(&resCount)
	if resCount != 0 {
		t.Errorf("reservation not released after worker failure: %d", resCount)
	}
	// Quota still free -> create succeeds (max_sandboxes=1, failed sandbox not active).
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 201 {
		t.Fatalf("create after failed create status=%d body=%s", status, body)
	}
	// cleanup and reset quota for reservation-expiry test
	_, _ = env.st.Pool.Exec(ctx, `UPDATE sandboxes SET state='stopped' WHERE tenant_id='t1'`)
	// Active unexpired reservation counts against quota.
	_, err = env.st.Pool.Exec(ctx, `INSERT INTO quota_reservations (id, tenant_id, kind, dimensions, expires_at, created_at) VALUES ('qres_manual','t1','create','{"sandboxes":1}'::jsonb, now()+interval '30 seconds', now())`)
	if err != nil {
		t.Fatal(err)
	}
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 429 {
		t.Fatalf("active reservation should count against quota: status=%d body=%s", status, body)
	}
	_, _ = env.st.Pool.Exec(ctx, `UPDATE quota_reservations SET expires_at = now() - interval '1 second' WHERE id='qres_manual'`)
	if _, err := env.svc.Reap(ctx); err != nil {
		t.Fatal(err)
	}
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM quota_reservations WHERE id='qres_manual'`).Scan(&resCount)
	if resCount != 0 {
		t.Errorf("expired reservation not reaped")
	}
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 201 {
		t.Fatalf("create after expired reservation reaped status=%d body=%s", status, body)
	}
}

func TestWorkerOfflineLeaseExpiryAndFencing(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	// Wrong bootstrap token -> 401.
	status, _, _ := doReq(t, http.MethodPost, env.api.URL+"/internal/workers/register", execsvc.RegisterRequest{ID: "w2", Endpoint: "http://x"}, authKey("wrong"))
	if status != 401 {
		t.Fatalf("register wrong bootstrap status=%d", status)
	}
	// Token for w1 cannot be used to heartbeat as another worker path.
	status, _, _ = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w2/heartbeat", execsvc.HeartbeatRequest{}, authKey(env.workerTok))
	if status != 403 {
		t.Fatalf("heartbeat cross-worker status=%d, want 403", status)
	}
	// Register w2 and test heartbeat update.
	w2Tok := registerWorker(t, env, "w2", "http://w2", map[string]any{"cpu_milli": 1000, "memory_bytes": 1 << 30, "max_sandboxes": 2, "templates": []string{"python"}}, map[string]int{"python": 0})
	status, _, body := doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w2/heartbeat", execsvc.HeartbeatRequest{
		Warm: map[string]int{"python": 2}, Usage: json.RawMessage(`{"cpu":1}`),
	}, authKey(w2Tok))
	if status != 200 {
		t.Fatalf("heartbeat w2 status=%d body=%s", status, body)
	}
	var wState string
	var warmRaw []byte
	if err := env.st.Pool.QueryRow(ctx, `SELECT state, warm FROM workers WHERE id='w2'`).Scan(&wState, &warmRaw); err != nil || wState != "online" || !strings.Contains(string(warmRaw), `"python": 2`) {
		t.Fatalf("worker w2 row state=%q warm=%s err=%v", wState, warmRaw, err)
	}
	// Offline threshold: backdate heartbeat, Reap marks offline, scheduler excludes.
	_, _ = env.st.Pool.Exec(ctx, `UPDATE workers SET last_heartbeat = now() - interval '10 seconds' WHERE id IN ('w1','w2')`)
	rep, err := env.svc.Reap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.WorkersOffline < 2 {
		t.Errorf("workers offline=%d, want >=2", rep.WorkersOffline)
	}
	_ = env.st.Pool.QueryRow(ctx, `SELECT state FROM workers WHERE id='w2'`).Scan(&wState)
	if wState != "offline" {
		t.Errorf("w2 state=%q, want offline", wState)
	}
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 503 || !strings.Contains(string(body), "no_capacity") {
		t.Fatalf("create with all workers offline status=%d body=%s", status, body)
	}

	// Heartbeat restores worker online and lease renewal works.
	status, _, _ = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/heartbeat", execsvc.HeartbeatRequest{Warm: map[string]int{"python": 1}}, authKey(env.workerTok))
	if status != 200 {
		t.Fatalf("heartbeat restore status=%d", status)
	}
	setQuotas(t, env, "t1", map[string]any{"max_sandboxes": 1})
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 201 {
		t.Fatalf("create after restore status=%d body=%s", status, body)
	}
	sb := decodeSandboxResp(t, body)
	// Heartbeat renews lease expiration into the future.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/heartbeat", execsvc.HeartbeatRequest{
		SandboxIDsWithEpoch: map[string]int64{sb.ID: 1},
	}, authKey(env.workerTok))
	if status != 200 || !strings.Contains(string(body), sb.ID) {
		t.Fatalf("heartbeat renew status=%d body=%s", status, body)
	}
	var future bool
	_ = env.st.Pool.QueryRow(ctx, `SELECT expires_at > now() + interval '5 seconds' FROM leases WHERE sandbox_id=$1`, sb.ID).Scan(&future)
	if !future {
		t.Errorf("lease expiry not extended by heartbeat")
	}
	// Expire lease -> Reap: stopped(worker_lost), lease gone, quota released, audit.
	_, _ = env.st.Pool.Exec(ctx, `UPDATE leases SET expires_at = now() - interval '1 second' WHERE sandbox_id=$1`, sb.ID)
	rep, err = env.svc.Reap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range rep.LeasesExpired {
		if id == sb.ID {
			found = true
		}
	}
	if !found {
		t.Errorf("LeasesExpired=%v missing %s", rep.LeasesExpired, sb.ID)
	}
	var state, reason string
	if err := env.st.Pool.QueryRow(ctx, `SELECT state, COALESCE(exit_reason,'') FROM sandboxes WHERE id=$1`, sb.ID).Scan(&state, &reason); err != nil || state != "stopped" || reason != "worker_lost" {
		t.Fatalf("sandbox after lease expiry state=%q reason=%q err=%v", state, reason, err)
	}
	var leaseCount int
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE sandbox_id=$1`, sb.ID).Scan(&leaseCount)
	if leaseCount != 0 {
		t.Errorf("lease still exists after expiry")
	}
	var auditCount int
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE sandbox_id=$1 AND kind='worker_lost'`, sb.ID).Scan(&auditCount)
	if auditCount == 0 {
		t.Errorf("missing worker_lost audit event")
	}
	// Old worker heartbeat can no longer renew the fenced lease.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/heartbeat", execsvc.HeartbeatRequest{
		SandboxIDsWithEpoch: map[string]int64{sb.ID: 1},
	}, authKey(env.workerTok))
	if status != 200 || strings.Contains(string(body), sb.ID) {
		t.Fatalf("fenced lease renewed unexpectedly: status=%d body=%s", status, body)
	}
	// Quota released -> new sandbox allowed with max_sandboxes=1.
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 201 {
		t.Fatalf("quota not released after worker_lost: status=%d body=%s", status, body)
	}
}

func insertCreatingSandbox(t *testing.T, env *testEnv, id, workerID string, epoch int64, age time.Duration) {
	t.Helper()
	ctx := context.Background()
	spec := fmt.Sprintf(`{"id":%q,"tenant":"t1","template":"python","tier":"native","resources":{"cpu_milli":1000,"memory_bytes":536870912,"pids_limit":64,"disk_bytes":67108864},"network":{"mode":"none"}}`, id)
	created := time.Now().Add(-age)
	_, err := env.st.Pool.Exec(ctx, `INSERT INTO sandboxes (id, tenant_id, template, tier, state, worker_id, spec, created_at, updated_at, expires_at) VALUES ($1,'t1','python','native','creating',$2,$3,$4,$4,$5)`,
		id, workerID, json.RawMessage(spec), created, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if epoch > 0 {
		_, err = env.st.Pool.Exec(ctx, `INSERT INTO leases (sandbox_id, worker_id, epoch, expires_at, renewed_at) VALUES ($1,$2,$3,now()+interval '15 seconds',now())`, id, workerID, epoch)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestReconcileCrashRecoveryCreatingTimeoutAndTTL(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	setQuotas(t, env, "t1", map[string]any{"max_sandboxes": 1, "max_vcpu_milli": 8000, "max_memory_bytes": 4 << 30})

	// --- CP crash remnants: creating >10s, expired reservation, stale idempotency pending, expired lease ---
	insertCreatingSandbox(t, env, "sb_crashed", "w1", 1, 12*time.Second)
	_, err := env.st.Pool.Exec(ctx, `INSERT INTO quota_reservations (id, tenant_id, kind, dimensions, expires_at, created_at) VALUES ('qres_old','t1','create','{"sandboxes":1}'::jsonb, now()-interval '1 second', now()-interval '31 seconds')`)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = env.st.Pool.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id,key,state,created_at,updated_at,expires_at) VALUES ('t1','k-crash','pending',now()-interval '40 seconds',now()-interval '40 seconds',now()+interval '1 day')`)
	rep, err := env.svc.Reap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.CreatingTimedOut) == 0 || rep.CreatingTimedOut[0] != "sb_crashed" {
		t.Errorf("CreatingTimedOut=%v, want sb_crashed", rep.CreatingTimedOut)
	}
	var state, reason string
	if err := env.st.Pool.QueryRow(ctx, `SELECT state, COALESCE(exit_reason,'') FROM sandboxes WHERE id='sb_crashed'`).Scan(&state, &reason); err != nil || state != "failed" || reason != "create_timeout" {
		t.Fatalf("crashed sandbox state=%q reason=%q err=%v", state, reason, err)
	}
	var n int
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE sandbox_id='sb_crashed'`).Scan(&n)
	if n != 0 {
		t.Errorf("creating timeout left lease")
	}
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM quota_reservations WHERE id='qres_old'`).Scan(&n)
	if n != 0 {
		t.Errorf("expired reservation not reaped")
	}
	var idemState string
	_ = env.st.Pool.QueryRow(ctx, `SELECT state FROM idempotency_keys WHERE tenant_id='t1' AND key='k-crash'`).Scan(&idemState)
	if idemState != "expired" {
		t.Errorf("pending idempotency state=%q, want expired", idemState)
	}
	// Quota not leaked: max_sandboxes=1, failed sandbox not counted, retry with same key succeeds.
	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"}, map[string]string{"Idempotency-Key": "k-crash"})
	if status != 201 {
		t.Fatalf("retry with crashed idempotency key status=%d body=%s", status, body)
	}
	sbOK := decodeSandboxResp(t, body)
	status, _, _ = doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+sbOK.ID, nil, authKey(env.apiKey))
	if status != 200 {
		t.Fatalf("cleanup delete status=%d", status)
	}

	// --- Worker reconcile: CP crashed after worker created sandbox (creating + actual running -> ready) ---
	insertCreatingSandbox(t, env, "sb_heal", "w1", 1, time.Second)
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/reconcile", execsvc.ReconcileRequest{
		Sandboxes: map[string]execsvc.ReconcileActual{"sb_heal": {Epoch: 1, State: "running"}},
	}, authKey(env.workerTok))
	if status != 200 {
		t.Fatalf("reconcile status=%d body=%s", status, body)
	}
	var rresp execsvc.ReconcileResponse
	_ = json.Unmarshal(body, &rresp)
	if rresp.Desired["sb_heal"] != 1 || len(rresp.Create) != 0 {
		t.Errorf("reconcile desired=%v create=%v", rresp.Desired, rresp.Create)
	}
	if err := env.st.Pool.QueryRow(ctx, `SELECT state FROM sandboxes WHERE id='sb_heal'`).Scan(&state); err != nil || state != "ready" {
		t.Fatalf("sb_heal state=%q err=%v, want ready", state, err)
	}
	// Cleanup sb_heal to free quota.
	_, _ = env.st.Pool.Exec(ctx, `DELETE FROM sandboxes WHERE id='sb_heal'`)

	// --- Missing creating sandbox is returned in Create; failure report marks failed ---
	insertCreatingSandbox(t, env, "sb_missing", "w1", 1, time.Second)
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/reconcile", execsvc.ReconcileRequest{}, authKey(env.workerTok))
	var r2 execsvc.ReconcileResponse
	_ = json.Unmarshal(body, &r2)
	if len(r2.Create) != 1 || r2.Create[0].SandboxID != "sb_missing" || r2.Create[0].Epoch != 1 || r2.Create[0].Spec.Template != "python" {
		t.Fatalf("expected Create for sb_missing, got %+v", r2)
	}
	status, _, _ = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/reconcile", execsvc.ReconcileRequest{
		Failed: []execsvc.ReconcileFailure{{SandboxID: "sb_missing", Epoch: 1, Error: "disk full"}},
	}, authKey(env.workerTok))
	if status != 200 {
		t.Fatalf("reconcile failure report status=%d", status)
	}
	if err := env.st.Pool.QueryRow(ctx, `SELECT state, COALESCE(exit_reason,'') FROM sandboxes WHERE id='sb_missing'`).Scan(&state, &reason); err != nil || state != "failed" || reason != "create_failed" {
		t.Fatalf("sb_missing state=%q reason=%q err=%v", state, reason, err)
	}
	// --- Extras and epoch mismatches are listed for deletion ---
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/reconcile", execsvc.ReconcileRequest{
		Sandboxes: map[string]execsvc.ReconcileActual{
			"ghost":   {Epoch: 1, State: "running"},
			"sb_heal": {Epoch: 999, State: "running"},
		},
	}, authKey(env.workerTok))
	var r3 execsvc.ReconcileResponse
	_ = json.Unmarshal(body, &r3)
	gotDel := append([]string(nil), r3.Delete...)
	sort.Strings(gotDel)
	if !contains(gotDel, "ghost") {
		t.Errorf("reconcile did not mark ghost for delete: %v", r3.Delete)
	}

	// --- TTL expiry -> worker delete + stopped(ttl) ---
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != 201 {
		t.Fatalf("create ttl sandbox status=%d body=%s", status, body)
	}
	ttlID := decodeSandboxResp(t, body).ID
	_, _ = env.st.Pool.Exec(ctx, `UPDATE sandboxes SET expires_at = now() - interval '1 second' WHERE id=$1`, ttlID)
	beforeDel := len(env.fake.deleteCalls())
	rep, err = env.svc.Reap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundTTL := false
	for _, id := range rep.TTLDestroyed {
		if id == ttlID {
			foundTTL = true
		}
	}
	if !foundTTL {
		t.Errorf("TTLDestroyed=%v missing %s", rep.TTLDestroyed, ttlID)
	}
	if len(env.fake.deleteCalls()) <= beforeDel {
		t.Errorf("TTL expiry did not call worker delete")
	}
	if err := env.st.Pool.QueryRow(ctx, `SELECT state, COALESCE(exit_reason,'') FROM sandboxes WHERE id=$1`, ttlID).Scan(&state, &reason); err != nil || state != "stopped" || reason != "ttl" {
		t.Fatalf("ttl sandbox state=%q reason=%q err=%v", state, reason, err)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestMigrationsSchemaAndRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	// Required tables exist.
	rows, err := env.st.Pool.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public'`)
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]bool{}
	for rows.Next() {
		var name string
		_ = rows.Scan(&name)
		tables[name] = true
	}
	rows.Close()
	for _, tbl := range allTables {
		if !tables[tbl] {
			t.Errorf("missing table %s", tbl)
		}
	}
	// Required columns / state columns.
	colChecks := []struct{ table, column string }{
		{"approvals", "requested_by"}, {"approvals", "consumed_at"},
		{"idempotency_keys", "state"}, {"idempotency_keys", "response"},
		{"quota_reservations", "dimensions"}, {"quota_reservations", "expires_at"},
		{"leases", "epoch"}, {"leases", "expires_at"},
		{"sandboxes", "spec"}, {"sandboxes", "exit_reason"},
		{"usage_daily", "exec_count"}, {"audit_events", "payload"},
	}
	for _, cc := range colChecks {
		var n int
		_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name=$1 AND column_name=$2`, cc.table, cc.column).Scan(&n)
		if n != 1 {
			t.Errorf("missing column %s.%s", cc.table, cc.column)
		}
	}
	// Indexes from DESIGN 3.4.
	for _, idx := range []string{"sandboxes_tenant_state_idx", "sandboxes_worker_state_idx", "leases_sandbox_id_key"} {
		var n int
		_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname=$1`, idx).Scan(&n)
		if n != 1 {
			t.Errorf("missing index %s", idx)
		}
	}
	// Down then Up works.
	dsn := testDSN()
	if err := rootstore.MigrateDown(ctx, dsn, true); err != nil {
		t.Fatalf("migrate down: %v", err)
	}
	var exists bool
	_ = env.st.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='tenants')`).Scan(&exists)
	if exists {
		t.Errorf("tenants table still exists after migration down")
	}
	if err := rootstore.MigrateUp(ctx, dsn); err != nil {
		t.Fatalf("migrate up after down: %v", err)
	}
	if err := env.st.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='leases')`).Scan(&exists); err != nil || !exists {
		t.Fatalf("leases table missing after re-migrate: %v", err)
	}
}

// ensure httptest import is used even if tests above change.
var _ = httptest.NewServer

func TestEgressPolicyQuotaAuditAndMetrics(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	egs := controlegress.NewService(env.st, env.metrics)
	// Insert a tenant policy overriding allow_hosts.
	doc := `{"egress":{"allow_hosts":["allowed.test","pypi.org"],"allowed_ports":[80,443],"max_conns":3}}`
	if _, err := env.st.Pool.Exec(ctx, `INSERT INTO policies (id, tenant_id, version, doc, active) VALUES ('pol_t1','t1',1,$1,true)`, json.RawMessage(doc)); err != nil {
		t.Fatal(err)
	}
	setQuotas(t, env, "t1", map[string]any{"egress_bytes_per_day": 100})
	pol, err := egs.Resolve(ctx, "t1", "sb_eg")
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.AllowHosts) != 2 || pol.AllowHosts[0] != "allowed.test" || pol.MaxBytes != 100 || pol.MaxConns != 3 {
		t.Fatalf("resolved policy=%+v", pol)
	}
	if err := controlegress.CheckAllowed(pol, "allowed.test", 443); err != nil {
		t.Errorf("allowed.test should be allowed: %v", err)
	}
	if err := controlegress.CheckAllowed(pol, "evil.test", 443); err == nil {
		t.Error("evil.test should not be allowed")
	}
	// Default policy (tenant without override) uses default hosts.
	if err := env.st.CreateTenant(ctx, "t2", "t2"); err != nil {
		t.Fatal(err)
	}
	pol2, err := egs.Resolve(ctx, "t2", "sb_default")
	if err != nil || len(pol2.AllowHosts) == 0 || pol2.AllowHosts[0] != "pypi.org" {
		t.Fatalf("default policy=%+v err=%v", pol2, err)
	}

	// Create sandbox row for audit FK-free payload (tenant exists).
	now := time.Now().UTC()
	ev := pegress.Event{
		Timestamp: now, TenantID: "t1", SandboxID: "sb_eg", Host: "allowed.test", Port: 443,
		Method: "POST", Allowed: true, BytesUp: 30, BytesDown: 50, Duration: 120 * time.Millisecond,
	}
	if err := egs.RecordEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}
	var used int64
	if err := env.st.Pool.QueryRow(ctx, `SELECT egress_bytes FROM usage_daily WHERE tenant_id='t1' AND day=$1::date`, now.Format("2006-01-02")).Scan(&used); err != nil || used != 80 {
		t.Fatalf("usage_daily egress_bytes=%d err=%v, want 80", used, err)
	}
	var auditN int
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id='t1' AND kind='egress_allowed'`).Scan(&auditN)
	if auditN != 1 {
		t.Errorf("egress_allowed audit count=%d, want 1", auditN)
	}
	// Remaining quota = 100 - 80 = 20.
	pol, err = egs.Resolve(ctx, "t1", "sb_eg")
	if err != nil || pol.MaxBytes != 20 {
		t.Fatalf("remaining MaxBytes=%d err=%v, want 20", pol.MaxBytes, err)
	}
	// Denied event -> audit egress_denied with reason + metric.
	if err := egs.RecordEvent(ctx, pegress.Event{
		Timestamp: now, TenantID: "t1", SandboxID: "sb_eg", Host: "evil.test", Port: 443,
		Method: "CONNECT", Allowed: false, Reason: pegress.ReasonNotAllowlisted,
	}); err != nil {
		t.Fatal(err)
	}
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE tenant_id='t1' AND kind='egress_denied' AND payload->>'reason'='not_allowlisted'`).Scan(&auditN)
	if auditN != 1 {
		t.Errorf("egress_denied audit count=%d, want 1", auditN)
	}
	// Metrics text contains egress bytes and denied counters (no tenant label).
	var mb strings.Builder
	env.metrics.WritePrometheus(&mb)
	mt := mb.String()
	for _, want := range []string{
		`airlock_egress_bytes_total{direction="up"} 30`,
		`airlock_egress_bytes_total{direction="down"} 50`,
		`airlock_egress_denied_total{reason="not_allowlisted"} 1`,
	} {
		if !strings.Contains(mt, want) {
			t.Errorf("metrics missing %q:\n%s", want, mt)
		}
	}
	if strings.Contains(mt, "tenant=") {
		t.Errorf("egress metrics must not carry tenant label")
	}
	// Exhaust quota -> MaxBytes negative -> proxy denies quota_exceeded.
	if err := egs.RecordEvent(ctx, pegress.Event{Timestamp: now, TenantID: "t1", SandboxID: "sb_eg", Allowed: true, BytesUp: 20}); err != nil {
		t.Fatal(err)
	}
	pol, err = egs.Resolve(ctx, "t1", "sb_eg")
	if err != nil || pol.MaxBytes >= 0 {
		t.Fatalf("exhausted policy MaxBytes=%d err=%v, want negative", pol.MaxBytes, err)
	}
}
