//go:build integration

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	pegress "github.com/axliupore/airlock/internal/egress"
)

func TestEgressInternalBridgePolicyAuditAndOwnership(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != http.StatusCreated {
		t.Fatalf("create sandbox status=%d body=%s", status, body)
	}
	sb := decodeSandboxResp(t, body)

	doc := `{"egress":{"allow_hosts":["allowed.test"],"allowed_ports":[80,443],"max_conns":2}}`
	if _, err := env.st.Pool.Exec(ctx,
		`INSERT INTO policies (id, tenant_id, version, doc, active) VALUES ('pol_egress_bridge','t1',1,$1,true)`,
		json.RawMessage(doc)); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	if _, err := env.st.Pool.Exec(ctx,
		`INSERT INTO tenant_quotas (tenant_id, quotas) VALUES ('t1', '{"egress_bytes_per_day": 1000}')
		 ON CONFLICT (tenant_id) DO UPDATE SET quotas = EXCLUDED.quotas`); err != nil {
		t.Fatalf("insert quota: %v", err)
	}

	workerAuth := withHeader("Authorization", "Bearer "+env.workerTok)
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/egress/resolve",
		map[string]any{"sandbox_id": sb.ID}, workerAuth)
	if status != http.StatusOK {
		t.Fatalf("resolve status=%d body=%s", status, body)
	}
	var resolved struct {
		Policy pegress.Policy `json:"policy"`
	}
	if err := json.Unmarshal(body, &resolved); err != nil {
		t.Fatalf("decode resolve: %v", err)
	}
	if len(resolved.Policy.AllowHosts) != 1 || resolved.Policy.AllowHosts[0] != "allowed.test" {
		t.Fatalf("allow_hosts=%v want [allowed.test]", resolved.Policy.AllowHosts)
	}
	if resolved.Policy.MaxConns != 2 || resolved.Policy.MaxBytes != 1000 {
		t.Fatalf("policy=%+v want max_conns=2 max_bytes=1000", resolved.Policy)
	}
	if resolved.Policy.TenantID != "t1" || resolved.Policy.SandboxID != sb.ID {
		t.Fatalf("policy identity=%+v", resolved.Policy)
	}

	// Unauthenticated requests must be rejected.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/egress/resolve",
		map[string]any{"sandbox_id": sb.ID})
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated resolve status=%d body=%s, want 401", status, body)
	}

	// A worker must not resolve or report for another worker's sandbox.
	if _, err := env.svc.ResolveEgressPolicy(ctx, "w-other", sb.ID); err == nil {
		t.Fatal("ResolveEgressPolicy for another worker succeeded, want forbidden")
	}

	now := time.Now().UTC()
	allowedEv := pegress.Event{
		Timestamp: now, TenantID: "spoofed-tenant", SandboxID: sb.ID,
		Host: "allowed.test", Port: 80, Method: "GET", Allowed: true,
		BytesUp: 10, BytesDown: 20, Duration: 5 * time.Millisecond,
	}
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/egress/events",
		map[string]any{"event": allowedEv}, workerAuth)
	if status != http.StatusOK {
		t.Fatalf("allowed event status=%d body=%s", status, body)
	}
	var used int64
	if err := env.st.Pool.QueryRow(ctx,
		`SELECT egress_bytes FROM usage_daily WHERE tenant_id='t1' AND day=$1::date`,
		now.Format("2006-01-02")).Scan(&used); err != nil || used != 30 {
		t.Fatalf("usage_daily egress_bytes=%d err=%v, want 30", used, err)
	}
	// Tenant comes from the sandbox row, never from the worker payload.
	var auditTenant string
	if err := env.st.Pool.QueryRow(ctx,
		`SELECT tenant_id FROM audit_events WHERE sandbox_id=$1 AND kind='egress_allowed' ORDER BY id DESC LIMIT 1`,
		sb.ID).Scan(&auditTenant); err != nil || auditTenant != "t1" {
		t.Fatalf("audit tenant=%q err=%v, want t1", auditTenant, err)
	}

	deniedEv := pegress.Event{
		Timestamp: now, SandboxID: sb.ID, Host: "evil.test", Port: 443,
		Method: "CONNECT", Allowed: false, Reason: pegress.ReasonNotAllowlisted,
	}
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/egress/events",
		map[string]any{"event": deniedEv}, workerAuth)
	if status != http.StatusOK {
		t.Fatalf("denied event status=%d body=%s", status, body)
	}
	var deniedN int
	if err := env.st.Pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_events WHERE sandbox_id=$1 AND kind='egress_denied' AND payload->>'reason'='not_allowlisted'`,
		sb.ID).Scan(&deniedN); err != nil || deniedN != 1 {
		t.Fatalf("egress_denied audit count=%d err=%v, want 1", deniedN, err)
	}
	if err := env.svc.RecordEgressEvent(ctx, "w-other", deniedEv); err == nil {
		t.Fatal("RecordEgressEvent for another worker succeeded, want forbidden")
	}

	// The CP metrics registry must expose the egress bridge counters.
	adminKey, _, err := env.st.CreateAPIKey(ctx, env.tenant, []string{"admin"})
	if err != nil {
		t.Fatalf("create admin key: %v", err)
	}
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/metrics", nil, authKey(adminKey))
	if status != http.StatusOK {
		t.Fatalf("metrics status=%d", status)
	}
	for _, want := range []string{
		`airlock_egress_bytes_total{direction="up"} 10`,
		`airlock_egress_bytes_total{direction="down"} 20`,
		`airlock_egress_denied_total{reason="not_allowlisted"} 1`,
	} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("metrics missing %q", want)
		}
	}
}
