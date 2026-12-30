//go:build integration

package api_test

import (
	"context"
	"net/http"
	"testing"
)

func TestChaosDBDisconnectRecovery(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != http.StatusCreated {
		t.Fatalf("pre-disconnect create status=%d body=%s", status, body)
	}
	// Spawn a few concurrent requests to populate the pgx pool, then kill all
	// backends for this database except the one issuing the SQL.
	for i := 0; i < 3; i++ {
		doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes", nil, authKey(env.apiKey))
	}
	if _, err := env.st.Pool.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE datname = current_database() AND pid <> pg_backend_pid()`); err != nil {
		t.Fatalf("terminate backends: %v", err)
	}
	// pgxpool should transparently reconnect for subsequent API/reaper calls.
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/templates", nil, authKey(env.apiKey))
	if status != http.StatusOK {
		t.Fatalf("GET templates after DB disconnect status=%d body=%s", status, body)
	}
	if _, err := env.svc.Reap(ctx); err != nil {
		t.Fatalf("Reap after DB disconnect: %v", err)
	}
	status, _, body = createSandbox(t, env, env.apiKey, map[string]any{"template": "python", "ttl_seconds": 60})
	if status != http.StatusCreated {
		t.Fatalf("create after DB disconnect status=%d body=%s", status, body)
	}
}
