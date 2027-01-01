//go:build integration

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/token"
)

func TestWorkerEnrollmentBindingAndEndpointValidation(t *testing.T) {
	env := newTestEnv(t)
	capRaw, _ := json.Marshal(map[string]any{"cpu_milli": 1000, "memory_bytes": 1 << 30, "max_sandboxes": 2, "templates": []string{"python"}})

	// First registration: bootstrap token suffices; a per-worker enrollment
	// secret is returned exactly once.
	status, _, body := doReq(t, http.MethodPost, env.api.URL+"/internal/workers/register",
		execsvc.RegisterRequest{ID: "w2", Endpoint: "http://w2.example:9091", Version: "test", Capacity: capRaw}, authKey(env.bootstrap))
	if status != http.StatusOK {
		t.Fatalf("first register status=%d body=%s", status, body)
	}
	var first execsvc.RegisterResponse
	if err := json.Unmarshal(body, &first); err != nil {
		t.Fatal(err)
	}
	if first.EnrollmentSecret == "" {
		t.Fatal("first registration must return an enrollment secret")
	}

	// A different bootstrap-token holder cannot hijack w2's ID and endpoint.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/register",
		execsvc.RegisterRequest{ID: "w2", Endpoint: "http://attacker.example", Version: "x", Capacity: capRaw}, authKey(env.bootstrap))
	if status != http.StatusForbidden || !strings.Contains(string(body), "worker_enrollment_required") {
		t.Fatalf("hijack without secret status=%d body=%s, want 403 worker_enrollment_required", status, body)
	}
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/register",
		execsvc.RegisterRequest{ID: "w2", Endpoint: "http://attacker.example", Version: "x", Capacity: capRaw, Secret: "wrong"}, authKey(env.bootstrap))
	if status != http.StatusForbidden || !strings.Contains(string(body), "worker_enrollment_mismatch") {
		t.Fatalf("hijack with wrong secret status=%d body=%s, want 403 worker_enrollment_mismatch", status, body)
	}
	var endpoint string
	if err := env.st.Pool.QueryRow(context.Background(), `SELECT endpoint FROM workers WHERE id='w2'`).Scan(&endpoint); err != nil || endpoint != "http://w2.example:9091" {
		t.Fatalf("endpoint changed by hijack attempt: %q err=%v", endpoint, err)
	}

	// Re-registration with the right secret succeeds (worker restart path) and
	// does not rotate the secret.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/register",
		execsvc.RegisterRequest{ID: "w2", Endpoint: "http://w2-new.example:9091", Version: "test", Capacity: capRaw, Secret: first.EnrollmentSecret}, authKey(env.bootstrap))
	if status != http.StatusOK {
		t.Fatalf("re-register with secret status=%d body=%s", status, body)
	}
	var second execsvc.RegisterResponse
	_ = json.Unmarshal(body, &second)
	if second.EnrollmentSecret != "" {
		t.Error("re-registration must not return the enrollment secret again")
	}
	if err := env.st.Pool.QueryRow(context.Background(), `SELECT endpoint FROM workers WHERE id='w2'`).Scan(&endpoint); err != nil || endpoint != "http://w2-new.example:9091" {
		t.Fatalf("endpoint after authenticated re-register = %q err=%v", endpoint, err)
	}

	// Endpoints are validated before being stored (CP RPC/SSRF target).
	for _, bad := range []string{"ftp://w2.example", "http://user:pass@w2.example", "http://w2.example/internal", "http://w2.example?x=1"} {
		status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/register",
			execsvc.RegisterRequest{ID: "w3", Endpoint: bad, Version: "test", Capacity: capRaw}, authKey(env.bootstrap))
		if status != http.StatusBadRequest {
			t.Errorf("register endpoint %q status=%d body=%s, want 400", bad, status, body)
		}
	}
}

func TestStoppingSandboxReaperAndReconcileFinalize(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", status, body)
	}
	sb := decodeSandboxResp(t, body)

	// Worker delete fails -> non-force DELETE returns 502 and leaves the
	// sandbox in stopping.
	env.fake.set(func(f *fakeWorker) { f.deleteFail = true })
	status, _, body = doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+sb.ID, nil, authKey(env.apiKey))
	if status != http.StatusBadGateway || !strings.Contains(string(body), "worker_delete_failed") {
		t.Fatalf("failed delete status=%d body=%s, want 502 worker_delete_failed", status, body)
	}
	var state string
	if err := env.st.Pool.QueryRow(ctx, `SELECT state FROM sandboxes WHERE id=$1`, sb.ID).Scan(&state); err != nil || state != "stopping" {
		t.Fatalf("state=%q err=%v, want stopping", state, err)
	}

	// Reconciler finalizes stopping sandboxes the worker no longer reports,
	// releasing the lease.
	if _, err := env.svc.ReconcileWorker(ctx, env.workerID, execsvc.ReconcileRequest{Sandboxes: map[string]execsvc.ReconcileActual{}}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.Pool.QueryRow(ctx, `SELECT state FROM sandboxes WHERE id=$1`, sb.ID).Scan(&state); err != nil || state != "stopped" {
		t.Fatalf("state after reconcile=%q err=%v, want stopped", state, err)
	}
	var leases int
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE sandbox_id=$1`, sb.ID).Scan(&leases)
	if leases != 0 {
		t.Errorf("leases after reconcile=%d, want 0", leases)
	}

	// Second scenario: worker still failing but stopping past StoppingTimeout
	// -> Reap retries the worker delete (force) and finalizes.
	env.fake.set(func(f *fakeWorker) { f.deleteFail = false })
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != http.StatusCreated {
		t.Fatalf("create2 status=%d body=%s", status, body)
	}
	sb2 := decodeSandboxResp(t, body)
	env.fake.set(func(f *fakeWorker) { f.deleteFail = true })
	status, _, _ = doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+sb2.ID, nil, authKey(env.apiKey))
	if status != http.StatusBadGateway {
		t.Fatalf("delete2 status=%d want 502", status)
	}
	if _, err := env.st.Pool.Exec(ctx, `UPDATE sandboxes SET updated_at=now()-interval '1 hour' WHERE id=$1`, sb2.ID); err != nil {
		t.Fatal(err)
	}
	env.fake.set(func(f *fakeWorker) { f.deleteFail = false })
	if _, err := env.svc.Reap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := env.st.Pool.QueryRow(ctx, `SELECT state FROM sandboxes WHERE id=$1`, sb2.ID).Scan(&state); err != nil || state != "stopped" {
		t.Fatalf("state after reap=%q err=%v, want stopped", state, err)
	}
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE sandbox_id=$1`, sb2.ID).Scan(&leases)
	if leases != 0 {
		t.Errorf("leases after reap=%d, want 0", leases)
	}
}

func TestWorkerCallbacksEnforceSandboxOwnership(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", status, body)
	}
	sb := decodeSandboxResp(t, body)

	rec := execsvc.ExecRecord{ID: "ex_own_1", SandboxID: sb.ID, TenantID: env.tenant, CmdPreview: "echo hi"}
	if err := env.svc.RecordExec(ctx, "w-other", rec); err == nil {
		t.Error("RecordExec from another worker must be rejected")
	}
	recTenant := rec
	recTenant.TenantID = "t2"
	if err := env.svc.RecordExec(ctx, env.workerID, recTenant); err == nil {
		t.Error("RecordExec with the wrong tenant must be rejected")
	}
	if err := env.svc.RecordExec(ctx, env.workerID, rec); err != nil {
		t.Errorf("RecordExec from the owning worker failed: %v", err)
	}

	review := execsvc.ReviewRequest{TenantID: env.tenant, SandboxID: sb.ID, ExecID: "ex_rev_1", Cmd: []string{"echo", "hi"}, Cwd: "/workspace"}
	if _, err := env.svc.ReviewExec(ctx, "w-other", review); err == nil {
		t.Error("ReviewExec from another worker must be rejected")
	}
	reviewTenant := review
	reviewTenant.TenantID = "t2"
	if _, err := env.svc.ReviewExec(ctx, env.workerID, reviewTenant); err == nil {
		t.Error("ReviewExec with the wrong tenant must be rejected")
	}
	if _, err := env.svc.ReviewExec(ctx, env.workerID, review); err != nil {
		t.Errorf("ReviewExec from the owning worker failed: %v", err)
	}
}

func TestIdempotentReplayReMintsSandboxToken(t *testing.T) {
	env := newTestEnv(t)
	env.svc.Config.SandboxTokenTTL = time.Second
	headers := map[string]string{"Idempotency-Key": "idem-replay-token-test"}

	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"}, headers)
	if status != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", status, body)
	}
	first := decodeSandboxResp(t, body)
	if first.SandboxToken == "" {
		t.Fatal("missing sandbox token")
	}
	time.Sleep(1200 * time.Millisecond)
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python"}, headers)
	if status != http.StatusCreated {
		t.Fatalf("replay status=%d body=%s", status, body)
	}
	second := decodeSandboxResp(t, body)
	if second.ID != first.ID {
		t.Fatalf("replay id=%q want %q", second.ID, first.ID)
	}
	if second.SandboxToken == first.SandboxToken {
		t.Fatal("replay returned the stored (expired) sandbox token")
	}
	claims, err := env.signer.Verifier().Verify(second.SandboxToken)
	if err != nil || claims.Type != token.TypeSandbox || claims.SandboxID != first.ID {
		t.Fatalf("replayed token invalid: claims=%+v err=%v", claims, err)
	}
}

func TestMetricsRequiresAdminUnlessPublic(t *testing.T) {
	env := newTestEnv(t)
	status, _, _ := doReq(t, http.MethodGet, env.api.URL+"/metrics", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /metrics status=%d, want 401", status)
	}
	status, _, _ = doReq(t, http.MethodGet, env.api.URL+"/metrics", nil, authKey(env.apiKey))
	if status != http.StatusForbidden {
		t.Fatalf("/metrics with sandbox:rw status=%d, want 403", status)
	}
	adminKey, _, err := env.st.CreateAPIKey(context.Background(), env.tenant, []string{token.ScopeAdmin})
	if err != nil {
		t.Fatal(err)
	}
	status, _, _ = doReq(t, http.MethodGet, env.api.URL+"/metrics", nil, authKey(adminKey))
	if status != http.StatusOK {
		t.Fatalf("/metrics with admin status=%d, want 200", status)
	}
}
