//go:build integration

package api_test

import (
	"net/http"
	"testing"
)

func TestInternalEndpointsRejectNonWorkerCredentials(t *testing.T) {
	env := newTestEnv(t)
	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != http.StatusCreated {
		t.Fatalf("create sandbox status=%d body=%s", status, body)
	}
	sb := decodeSandboxResp(t, body)

	internal := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/internal/egress/resolve", map[string]any{"sandbox_id": sb.ID}},
		{http.MethodPost, "/internal/egress/events", map[string]any{"event": map[string]any{}}},
		{http.MethodPost, "/internal/review", map[string]any{}},
		{http.MethodPost, "/internal/execs", map[string]any{}},
		{http.MethodPost, "/internal/workers/w1/heartbeat", map[string]any{}},
		{http.MethodPost, "/internal/workers/w1/reconcile", map[string]any{}},
	}
	creds := []struct {
		name  string
		token string
	}{
		{"api-key", env.apiKey},
		{"sandbox-token", sb.SandboxToken},
		{"bogus", "not-a-worker-token"},
	}
	for _, cred := range creds {
		for _, ep := range internal {
			status, _, body := doReq(t, ep.method, env.api.URL+ep.path, ep.body,
				withHeader("Authorization", "Bearer "+cred.token))
			if status != http.StatusUnauthorized {
				t.Errorf("%s on %s status=%d body=%s, want 401", cred.name, ep.path, status, body)
			}
		}
	}

	// A worker token is not an API key and must not authenticate public /v1.
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/sandboxes", nil,
		withHeader("Authorization", "Bearer "+env.workerTok))
	if status != http.StatusUnauthorized {
		t.Errorf("worker token on /v1/sandboxes status=%d body=%s, want 401", status, body)
	}
	// A worker token for w1 cannot act on another worker's path.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w-other/heartbeat",
		map[string]any{}, withHeader("Authorization", "Bearer "+env.workerTok))
	if status != http.StatusForbidden {
		t.Errorf("worker token on other worker path status=%d body=%s, want 403", status, body)
	}
}
