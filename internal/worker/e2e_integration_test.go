//go:build integration && linux

package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/control/api"
	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/control/service"
	cstore "github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/internal/control/token"
	"github.com/axliupore/airlock/internal/obs"
	rootstore "github.com/axliupore/airlock/internal/store"
	"github.com/axliupore/airlock/internal/store/blob"
	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5"
)

func e2ePrepareDB(t *testing.T) (string, *cstore.Store) {
	t.Helper()
	candidates := []string{}
	envDSN := os.Getenv("AIRLOCK_E2E_DATABASE_URL")
	if envDSN != "" {
		candidates = append(candidates, envDSN)
	}
	candidates = append(candidates,
		"postgres://postgres:password@127.0.0.1:5432/airlock_e2e_test?sslmode=disable",
		"postgres://postgres:password@host.docker.internal:5432/airlock_e2e_test?sslmode=disable",
	)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, dsn := range candidates {
		u, err := url.Parse(dsn)
		if err != nil {
			continue
		}
		admin := *u
		admin.Path = "/postgres"
		conn, err := pgx.Connect(ctx, admin.String())
		if err != nil {
			continue
		}
		dbName := strings.TrimPrefix(u.Path, "/")
		_, _ = conn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize())
		_ = conn.Close(ctx)
		if err := rootstore.MigrateUp(ctx, dsn); err != nil {
			t.Fatalf("e2e migrate: %v", err)
		}
		st, err := cstore.Open(ctx, dsn)
		if err != nil {
			t.Fatalf("e2e open store: %v", err)
		}
		// If we used the default test DSN (no explicit env override), drop the
		// database after the test so no test database is left behind. Cleanups
		// run LIFO: st.Close is registered after this, so it runs first and
		// the drop happens once connections are closed.
		if envDSN == "" {
			t.Cleanup(func() { dropE2EDatabase(dsn) })
		}
		t.Cleanup(st.Close)
		tables := "idempotency_keys, audit_events, usage_daily, quota_reservations, tenant_quotas, decisions, leases, approvals, policies, snapshots, execs, sandboxes, workers, templates, api_keys, tenants"
		if _, err := st.Pool.Exec(ctx, "TRUNCATE TABLE "+tables+" RESTART IDENTITY CASCADE"); err != nil {
			t.Fatalf("e2e truncate: %v", err)
		}
		return dsn, st
	}
	t.Skip("Postgres not reachable for e2e test (set AIRLOCK_E2E_DATABASE_URL)")
	return "", nil
}

func dropE2EDatabase(dsn string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	u, err := url.Parse(dsn)
	if err != nil {
		return
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" {
		return
	}
	admin := *u
	admin.Path = "/postgres"
	conn, err := pgx.Connect(ctx, admin.String())
	if err != nil {
		return
	}
	defer conn.Close(ctx)
	_, _ = conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{dbName}.Sanitize()+" WITH (FORCE)")
}

type wsTestClient struct {
	conn   *websocket.Conn
	t      *testing.T
	stdout strings.Builder
	stderr strings.Builder
}

func dialWS(t *testing.T, execURL, tokenStr string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := strings.Replace(execURL, "http://", "ws://", 1)
	wsURL = strings.Replace(wsURL, "https://", "wss://", 1)
	hdr := http.Header{}
	if tokenStr != "" {
		hdr.Set("Authorization", "Bearer "+tokenStr)
	}
	return websocket.DefaultDialer.Dial(wsURL, hdr)
}

func newWSClient(t *testing.T, conn *websocket.Conn) *wsTestClient {
	return &wsTestClient{conn: conn, t: t}
}

func (w *wsTestClient) send(frame any) {
	w.t.Helper()
	if err := w.conn.WriteJSON(frame); err != nil {
		w.t.Fatalf("ws write: %v", err)
	}
}

func (w *wsTestClient) readFrame(timeout time.Duration) map[string]any {
	w.t.Helper()
	_ = w.conn.SetReadDeadline(time.Now().Add(timeout))
	var f map[string]any
	if err := w.conn.ReadJSON(&f); err != nil {
		w.t.Fatalf("ws read: %v (stdout=%q stderr=%q)", err, w.stdout.String(), w.stderr.String())
	}
	switch strVal(f, "type") {
	case "stdout":
		w.stdout.WriteString(strVal(f, "data"))
	case "stderr":
		w.stderr.WriteString(strVal(f, "data"))
	case "error":
		w.t.Fatalf("ws error frame: %v", f)
	}
	return f
}

func (w *wsTestClient) readUntilExit(timeout time.Duration) map[string]any {
	w.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			w.t.Fatalf("timed out waiting for exit frame (stdout=%q stderr=%q)", w.stdout.String(), w.stderr.String())
		}
		f := w.readFrame(rem)
		if strVal(f, "type") == "exit" {
			return f
		}
	}
}

func (w *wsTestClient) waitOutput(substr string, timeout time.Duration) {
	w.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if strings.Contains(w.stdout.String()+w.stderr.String(), substr) {
			return
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("did not see %q; stdout=%q stderr=%q", substr, w.stdout.String(), w.stderr.String())
		}
		f := w.readFrame(time.Until(deadline))
		if strVal(f, "type") == "exit" {
			if strings.Contains(w.stdout.String()+w.stderr.String(), substr) {
				return
			}
			w.t.Fatalf("exit before seeing %q: %v stdout=%q stderr=%q", substr, f, w.stdout.String(), w.stderr.String())
		}
	}
}

func strVal(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

func numVal(m map[string]any, k string) float64 {
	v, _ := m[k].(float64)
	return v
}

func TestControlPlaneWorkerWebSocketExecEndToEnd(t *testing.T) {
	requireIntegrationEnv(t)
	_, st := e2ePrepareDB(t)
	ctx := context.Background()

	// Install a span recorder before any HTTP calls.
	type spanRec struct {
		Name, TraceID, SpanID, ParentID string
	}
	var spanMu sync.Mutex
	var spans []*spanRec
	obs.SetSpanExporter(func(s *obs.Span) {
		spanMu.Lock()
		spans = append(spans, &spanRec{Name: s.Name, TraceID: s.TraceID, SpanID: s.SpanID, ParentID: s.ParentID})
		spanMu.Unlock()
	})
	defer obs.SetSpanExporter(nil)
	snapshotSpans := func() []*spanRec {
		spanMu.Lock()
		defer spanMu.Unlock()
		return append([]*spanRec(nil), spans...)
	}

	// Worker: real Manager with a warm pool of 1 python container.
	mgr := newTestManager(t, func(c *Config) {
		c.WarmPool = map[string]int{"python": 1}
		c.UIDSlots = 16
	})
	waitWarmReady(t, mgr, "python", 1, 10*time.Second)

	// Control plane.
	_, priv, err := token.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := token.NewSigner(priv)
	bootstrap := "bootstrap-e2e-secret"
	metrics := obs.NewRegistry()
	svc := service.New(st, signer, service.NewHTTPWorkerClient(), metrics, service.Config{})
	blobStore, err := blob.NewLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc.Blob = blobStore
	apiSrv := api.NewServer(svc, api.Config{WorkerBootstrapToken: bootstrap, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), MetricsPublic: true})
	apiTS := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(apiTS.Close)

	// Worker HTTP server + agent.
	wServer := NewServer(mgr, ServerConfig{ID: "w-e2e", Endpoint: "http://placeholder", Version: "e2e", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	wTS := httptest.NewUnstartedServer(wServer.Handler())
	wTS.Start()
	t.Cleanup(wTS.Close)
	wServer.cfg.Endpoint = wTS.URL
	agent := NewAgent(mgr, wServer, AgentConfig{
		CPURL: apiTS.URL, WorkerID: "w-e2e", Endpoint: wTS.URL, Version: "e2e",
		BootstrapToken: bootstrap, HeartbeatInterval: 300 * time.Millisecond, ReconcileInterval: 300 * time.Millisecond,
		CPUMilli: 4000, MemoryBytes: 8 << 30, MaxSandboxes: 10, Templates: []string{"python"},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	agentCtx, cancelAgent := context.WithCancel(context.Background())
	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		_ = agent.Run(agentCtx)
	}()

	// Seed tenant/key/template/quotas.
	if err := st.CreateTenant(ctx, "t1", "tenant one"); err != nil {
		t.Fatal(err)
	}
	apiKey, apiKeyID, err := st.CreateAPIKey(ctx, "t1", []string{"sandbox:rw", "approval:write", "audit:read", "policy:write"})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := `{"name":"python","version":"3.12-v1","workdir":"/workspace","env":{"PATH":"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root","LANG":"C.UTF-8"},"resources":{"cpu_milli":1000,"memory_bytes":134217728,"pids_limit":64,"disk_bytes":268435456}}`
	if err := st.UpsertTemplate(ctx, "python", "3.12-v1", json.RawMessage(tmpl)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `INSERT INTO tenant_quotas (tenant_id, quotas) VALUES ('t1','{"max_sandboxes":1,"max_vcpu_milli":4000,"max_memory_bytes":2147483648}')`); err != nil {
		t.Fatal(err)
	}

	// Wait until the agent has registered and heartbeat shows warm ready.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if agent.WorkerToken() != "" {
			var warmRaw []byte
			var state string
			if err := st.Pool.QueryRow(ctx, `SELECT state, warm FROM workers WHERE id='w-e2e'`).Scan(&state, &warmRaw); err == nil && state == "online" && strings.Contains(string(warmRaw), `"python": 1`) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker agent did not register/heartbeat in time")
		}
		time.Sleep(50 * time.Millisecond)
	}

	httpDo := func(method, u string, body any, headers map[string]string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, u, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, u, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}
	apiHeaders := map[string]string{"Authorization": "Bearer " + apiKey}

	// Create sandbox via CP -> warm claim on real worker.
	status, body := httpDo(http.MethodPost, apiTS.URL+"/v1/sandboxes", map[string]any{
		"template": "python", "ttl_seconds": 120,
		"resources": map[string]any{"cpu_milli": 1000, "memory_bytes": 128 << 20, "pids_limit": 64},
	}, apiHeaders)
	if status != 201 {
		t.Fatalf("create sandbox status=%d body=%s", status, body)
	}
	var sbResp service.SandboxResponse
	if err := json.Unmarshal(body, &sbResp); err != nil {
		t.Fatal(err)
	}
	if sbResp.State != "ready" || sbResp.ID == "" || sbResp.ExecURL == "" {
		t.Fatalf("bad sandbox resp: %+v", sbResp)
	}
	if !strings.HasPrefix(sbResp.ExecURL, wTS.URL) {
		t.Errorf("exec_url=%q not pointing at worker %q", sbResp.ExecURL, wTS.URL)
	}
	// Warm pool hit on the real worker.
	var warmHits int64
	for _, ws := range mgr.WarmStats() {
		if ws.Template == "python" {
			warmHits = ws.Hits
		}
	}
	if warmHits != 1 {
		t.Errorf("warm pool hits=%d, want 1 (warm placement)", warmHits)
	}
	// CP DB state ready, lease epoch 1.
	var sbState string
	var epoch int64
	if err := st.Pool.QueryRow(ctx, `SELECT s.state, l.epoch FROM sandboxes s JOIN leases l ON l.sandbox_id=s.id WHERE s.id=$1`, sbResp.ID).Scan(&sbState, &epoch); err != nil || sbState != "ready" || epoch != 1 {
		t.Fatalf("sandbox DB state=%q epoch=%d err=%v", sbState, epoch, err)
	}

	// CP Prometheus metrics visible (includes create/active/warm/worker age).
	status, body = httpDo(http.MethodGet, apiTS.URL+"/metrics", nil, nil)
	if status != 200 {
		t.Fatalf("CP /metrics status=%d", status)
	}
	metricsText := string(body)
	for _, metric := range []string{
		"airlock_sandbox_create_total", "airlock_sandbox_create_seconds",
		"airlock_sandboxes_active", "airlock_warm_pool_ready", "airlock_worker_heartbeat_age_seconds",
	} {
		if !strings.Contains(metricsText, metric) {
			t.Errorf("CP /metrics missing %s", metric)
		}
	}
	if strings.Contains(metricsText, `tenant=`) {
		t.Errorf("CP /metrics must not contain tenant label")
	}
	if !strings.Contains(metricsText, `mode="warm"`) {
		t.Errorf("CP /metrics should record warm create latency (mode=warm):\n%s", metricsText)
	}

	// --- WS exec: streaming stdout/stderr + exit contract + DB records ---
	conn, resp, err := dialWS(t, sbResp.ExecURL, sbResp.SandboxToken)
	if err != nil {
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		t.Fatalf("ws dial: %v status=%d", err, code)
	}
	ws := newWSClient(t, conn)
	ws.send(execsvc.WSClientFrame{Cmd: []string{"/bin/sh", "-c", "echo hello-ws; echo err-ws >&2"}, Cwd: "/workspace"})
	exit := ws.readUntilExit(20 * time.Second)
	_ = conn.Close()
	if ws.stdout.String() != "hello-ws\n" {
		t.Errorf("ws stdout=%q", ws.stdout.String())
	}
	if ws.stderr.String() != "err-ws\n" {
		t.Errorf("ws stderr=%q", ws.stderr.String())
	}
	if strVal(exit, "reason") != "exited" || numVal(exit, "exit_code") != 0 || numVal(exit, "signal") != 0 {
		t.Fatalf("ws exit frame=%v", exit)
	}
	usage, _ := exit["usage"].(map[string]any)
	if usage == nil {
		t.Fatalf("exit frame missing usage: %v", exit)
	}
	for _, k := range []string{"cpu_usec", "maxrss_bytes", "oom_killed", "truncated"} {
		if _, ok := usage[k]; !ok {
			t.Errorf("exit usage missing %s: %v", k, usage)
		}
	}
	// Wait briefly for CP bookkeeping visibility (report is awaited before exit, so should be immediate).
	var execID, execReason, cmdPreview, decisionID, usageRaw []byte
	var exitCode int
	var tty bool
	err = func() error {
		deadline := time.Now().Add(3 * time.Second)
		for {
			err := st.Pool.QueryRow(ctx, `SELECT id, cmd_preview, tty, COALESCE(decision_id,''), exit_code, COALESCE(exit_reason,''), usage
				FROM execs WHERE sandbox_id=$1 ORDER BY ended_at DESC LIMIT 1`, sbResp.ID).
				Scan(&execID, &cmdPreview, &tty, &decisionID, &exitCode, &execReason, &usageRaw)
			if err == nil {
				return nil
			}
			if time.Now().After(deadline) {
				return err
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	if err != nil {
		t.Fatalf("execs row not recorded: %v", err)
	}
	if exitCode != 0 || string(execReason) != "exited" || tty || string(decisionID) == "" || !strings.Contains(string(cmdPreview), "hello-ws") || !strings.Contains(string(usageRaw), "cpu_usec") {
		t.Errorf("execs row mismatch: id=%s preview=%s tty=%v decision=%s code=%d reason=%s usage=%s", execID, cmdPreview, tty, decisionID, exitCode, execReason, usageRaw)
	}
	var decCount int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM decisions WHERE id=$1 AND decision='allow' AND source IN ('policy','static','approval')`, string(decisionID)).Scan(&decCount); err != nil || decCount != 1 {
		t.Errorf("decision row missing: count=%d err=%v", decCount, err)
	}
	_ = apiKeyID
	// usage_daily incremented.
	deadline = time.Now().Add(2 * time.Second)
	for {
		var cnt int64
		_ = st.Pool.QueryRow(ctx, `SELECT COALESCE(SUM(exec_count),0) FROM usage_daily WHERE tenant_id='t1'`).Scan(&cnt)
		if cnt >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Errorf("usage_daily exec_count not incremented")
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// CP GET detail usage.
	status, body = httpDo(http.MethodGet, apiTS.URL+"/v1/sandboxes/"+sbResp.ID, nil, apiHeaders)
	if status != 200 {
		t.Fatalf("get detail status=%d body=%s", status, body)
	}
	var detail service.SandboxDetail
	_ = json.Unmarshal(body, &detail)
	if detail.State != "ready" || detail.Usage.ExecCount < 1 {
		t.Errorf("detail after exec: state=%s usage=%+v", detail.State, detail.Usage)
	}

	// --- WS TTY + resize ---
	conn, resp, err = dialWS(t, sbResp.ExecURL, sbResp.SandboxToken)
	if err != nil {
		t.Fatalf("ws tty dial: %v", err)
	}
	ws = newWSClient(t, conn)
	ws.send(execsvc.WSClientFrame{Cmd: []string{"/bin/sh"}, TTY: true, Rows: 24, Cols: 80})
	ws.send(execsvc.WSClientFrame{Type: "stdin", Data: "stty size\n"})
	ws.waitOutput("24 80", 10*time.Second)
	ws.send(execsvc.WSClientFrame{Type: "resize", Rows: 40, Cols: 100})
	time.Sleep(60 * time.Millisecond)
	ws.send(execsvc.WSClientFrame{Type: "stdin", Data: "stty size\n"})
	ws.waitOutput("40 100", 10*time.Second)
	ws.send(execsvc.WSClientFrame{Type: "stdin", Data: "exit\n"})
	exit = ws.readUntilExit(10 * time.Second)
	_ = conn.Close()
	if strVal(exit, "reason") != "exited" || numVal(exit, "exit_code") != 0 {
		t.Fatalf("tty exit=%v stdout=%q", exit, ws.stdout.String())
	}
	// TTY merges stderr into stdout: running a command writing stderr produces stdout data only.
	conn, _, err = dialWS(t, sbResp.ExecURL, sbResp.SandboxToken)
	if err != nil {
		t.Fatal(err)
	}
	ws = newWSClient(t, conn)
	ws.send(execsvc.WSClientFrame{Cmd: []string{"/bin/sh", "-c", "echo only-stderr >&2"}, TTY: true, Rows: 24, Cols: 80})
	exit = ws.readUntilExit(10 * time.Second)
	_ = conn.Close()
	if !strings.Contains(ws.stdout.String(), "only-stderr") || ws.stderr.String() != "" {
		t.Errorf("tty should merge stderr to stdout: stdout=%q stderr=%q", ws.stdout.String(), ws.stderr.String())
	}

	// --- WS timeout frame ---
	conn, _, err = dialWS(t, sbResp.ExecURL, sbResp.SandboxToken)
	if err != nil {
		t.Fatal(err)
	}
	ws = newWSClient(t, conn)
	ws.send(execsvc.WSClientFrame{Cmd: []string{"/bin/sleep", "300"}, TimeoutMS: 300})
	start := time.Now()
	exit = ws.readUntilExit(15 * time.Second)
	_ = conn.Close()
	if strVal(exit, "reason") != "timeout" {
		t.Fatalf("timeout frame=%v", exit)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("ws timeout took too long: %s", time.Since(start))
	}

	// --- Token renewal + unauthorized token rejection ---
	status, body = httpDo(http.MethodPost, apiTS.URL+"/v1/sandboxes/"+sbResp.ID+"/token", nil, apiHeaders)
	if status != 200 {
		t.Fatalf("token renew status=%d body=%s", status, body)
	}
	var tokResp service.TokenResponse
	_ = json.Unmarshal(body, &tokResp)
	if tokResp.SandboxToken == "" || tokResp.SandboxToken == sbResp.SandboxToken || !strings.HasSuffix(tokResp.ExecURL, "/v1/sandboxes/"+sbResp.ID+"/exec") {
		t.Fatalf("bad token renew resp: %+v", tokResp)
	}
	conn, _, err = dialWS(t, tokResp.ExecURL, tokResp.SandboxToken)
	if err != nil {
		t.Fatalf("dial with renewed token: %v", err)
	}
	ws = newWSClient(t, conn)
	ws.send(execsvc.WSClientFrame{Cmd: []string{"/bin/echo", "renewed"}})
	exit = ws.readUntilExit(10 * time.Second)
	_ = conn.Close()
	if ws.stdout.String() != "renewed\n" || strVal(exit, "reason") != "exited" {
		t.Errorf("renewed token exec: stdout=%q exit=%v", ws.stdout.String(), exit)
	}
	// Bad token -> 401 before upgrade.
	_, resp, err = dialWS(t, tokResp.ExecURL, "not-a-valid-token")
	if err == nil || resp == nil || resp.StatusCode != 401 {
		t.Errorf("bad token should be 401: err=%v resp=%v", err, resp)
	}
	// Token for another sandbox -> 403.
	otherTok, _, _ := svc.IssueSandboxToken("t1", "sb_other")
	_, resp, err = dialWS(t, tokResp.ExecURL, otherTok)
	if err == nil || resp == nil || resp.StatusCode != 403 {
		t.Errorf("cross-sandbox token should be 403: err=%v resp=%v", err, resp)
	}
	// Token with wrong scope -> 403.
	now := time.Now()
	noScopeTok, _ := signer.Sign(token.Claims{Type: token.TypeSandbox, Tenant: "t1", SandboxID: sbResp.ID, Scopes: []string{"audit:read"}, IssuedAt: now.Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()})
	_, resp, err = dialWS(t, tokResp.ExecURL, noScopeTok)
	if err == nil || resp == nil || resp.StatusCode != 403 {
		t.Errorf("no-scope token should be 403: err=%v resp=%v", err, resp)
	}

	// --- Guardrail approval flow over WS: approval_required -> approve -> retry succeeds -> replay asks again ---
	approverKey, _, err := st.CreateAPIKey(ctx, "t1", []string{"approval:write", "audit:read"})
	if err != nil {
		t.Fatal(err)
	}
	policyDoc := map[string]any{
		"version":  1,
		"defaults": map[string]any{"require_distinct_approver": true, "approval_ttl": "10m"},
		"rules": []map[string]any{
			{"id": "approve-echo", "match": map[string]any{"argv0_in": []string{"echo"}}, "action": "require_approval"},
		},
	}
	status, body = httpDo(http.MethodPut, apiTS.URL+"/v1/policies", policyDoc, apiHeaders)
	if status != 200 {
		t.Fatalf("PUT policy status=%d body=%s", status, body)
	}
	readApprovalID := func(cmd []string, env map[string]string) (string, map[string]any) {
		t.Helper()
		c, _, derr := dialWS(t, tokResp.ExecURL, tokResp.SandboxToken)
		if derr != nil {
			t.Fatalf("approval ws dial: %v", derr)
		}
		defer c.Close()
		if err := c.WriteJSON(execsvc.WSClientFrame{Cmd: cmd, Cwd: "/workspace", Env: env}); err != nil {
			t.Fatalf("approval ws write: %v", err)
		}
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		var f map[string]any
		if err := c.ReadJSON(&f); err != nil {
			t.Fatalf("approval ws read: %v", err)
		}
		return strVal(f, "approval_id"), f
	}
	approvalID, frame := readApprovalID([]string{"/bin/echo", "approval-me"}, nil)
	if strVal(frame, "type") != "error" || strVal(frame, "code") != "approval_required" || approvalID == "" {
		t.Fatalf("expected approval_required error frame, got %v", frame)
	}
	// Requester key has approval:write too, but distinct approver is enforced.
	status, body = httpDo(http.MethodPost, apiTS.URL+"/v1/approvals/"+approvalID+"/decide", map[string]any{"approve": true, "note": "self"}, apiHeaders)
	if status != 403 || !strings.Contains(string(body), "self_approval_forbidden") {
		t.Fatalf("self approve status=%d body=%s", status, body)
	}
	approverHeaders := map[string]string{"Authorization": "Bearer " + approverKey}
	status, body = httpDo(http.MethodPost, apiTS.URL+"/v1/approvals/"+approvalID+"/decide", map[string]any{"approve": true, "note": "lgtm"}, approverHeaders)
	if status != 200 || !strings.Contains(string(body), `"status":"approved"`) {
		t.Fatalf("approve status=%d body=%s", status, body)
	}
	// Retry identical command -> approved once, allowed and executed.
	conn, _, err = dialWS(t, tokResp.ExecURL, tokResp.SandboxToken)
	if err != nil {
		t.Fatalf("retry ws dial: %v", err)
	}
	ws = newWSClient(t, conn)
	ws.send(execsvc.WSClientFrame{Cmd: []string{"/bin/echo", "approval-me"}, Cwd: "/workspace"})
	exit = ws.readUntilExit(10 * time.Second)
	_ = conn.Close()
	if ws.stdout.String() != "approval-me\n" || strVal(exit, "reason") != "exited" {
		t.Errorf("approved retry stdout=%q exit=%v", ws.stdout.String(), exit)
	}
	// Different env must not reuse the approval and same command now asks again.
	approvalID2, frame2 := readApprovalID([]string{"/bin/echo", "approval-me"}, nil)
	if strVal(frame2, "code") != "approval_required" || approvalID2 == "" || approvalID2 == approvalID {
		t.Fatalf("replay after consume should require a new approval: id=%q frame=%v", approvalID2, frame2)
	}
	changedID, frame3 := readApprovalID([]string{"/bin/echo", "approval-me"}, map[string]string{"EXTRA": "1"})
	if strVal(frame3, "code") != "approval_required" || changedID == "" || changedID == approvalID2 {
		t.Fatalf("changed env must not reuse pending approval: id=%q frame=%v", changedID, frame3)
	}

	// --- Snapshot + fork + file API through real CP/worker ---
	if _, err := st.Pool.Exec(ctx, `UPDATE tenant_quotas SET quotas='{"max_sandboxes":10,"max_vcpu_milli":40000,"max_memory_bytes":8589934592}' WHERE tenant_id='t1'`); err != nil {
		t.Fatal(err)
	}
	fileURL := apiTS.URL + "/v1/sandboxes/" + sbResp.ID + "/files?path=/workspace/snap.txt"
	preq, err := http.NewRequest(http.MethodPut, fileURL, strings.NewReader("snap-content\n"))
	if err != nil {
		t.Fatal(err)
	}
	preq.Header.Set("Content-Type", "application/octet-stream")
	preq.Header.Set("Authorization", "Bearer "+apiKey)
	presp, err := http.DefaultClient.Do(preq)
	if err != nil {
		t.Fatal(err)
	}
	pbody, _ := io.ReadAll(presp.Body)
	_ = presp.Body.Close()
	if presp.StatusCode != 200 {
		t.Fatalf("put file via CP proxy status=%d body=%s", presp.StatusCode, pbody)
	}
	greq, _ := http.NewRequest(http.MethodGet, fileURL, nil)
	greq.Header.Set("Authorization", "Bearer "+apiKey)
	gresp, err := http.DefaultClient.Do(greq)
	if err != nil {
		t.Fatal(err)
	}
	gbody, _ := io.ReadAll(gresp.Body)
	_ = gresp.Body.Close()
	if gresp.StatusCode != 200 || string(gbody) != "snap-content\n" {
		t.Fatalf("get file via CP proxy status=%d body=%q", gresp.StatusCode, gbody)
	}
	status, body = httpDo(http.MethodPost, apiTS.URL+"/v1/sandboxes/"+sbResp.ID+"/snapshot", map[string]any{"name": "e2e-snap"}, apiHeaders)
	if status != 201 {
		t.Fatalf("snapshot create status=%d body=%s", status, body)
	}
	var snapResp struct {
		SnapshotID string           `json:"snapshot_id"`
		Snapshot   service.Snapshot `json:"snapshot"`
	}
	if err := json.Unmarshal(body, &snapResp); err != nil || snapResp.SnapshotID == "" || snapResp.Snapshot.Digest == "" {
		t.Fatalf("snapshot resp=%s err=%v", body, err)
	}
	if mgr.HasSnapshotLayer(snapResp.Snapshot.Digest) {
		t.Errorf("snapshot layer unexpectedly cached before fork")
	}
	status, body = httpDo(http.MethodPost, apiTS.URL+"/v1/snapshots/"+snapResp.SnapshotID+"/fork", map[string]any{"count": 2}, apiHeaders)
	if status != 201 {
		t.Fatalf("fork status=%d body=%s", status, body)
	}
	var forks []service.SandboxResponse
	if err := json.Unmarshal(body, &forks); err != nil || len(forks) != 2 {
		t.Fatalf("fork resp=%s err=%v", body, err)
	}
	if !mgr.HasSnapshotLayer(snapResp.Snapshot.Digest) {
		t.Errorf("snapshot layer not cached on worker after fork")
	}
	for i, f := range forks {
		if f.State != "ready" || !strings.HasPrefix(f.ExecURL, wTS.URL) || f.SandboxToken == "" {
			t.Fatalf("fork %d bad response: %+v", i, f)
		}
		c, _, derr := dialWS(t, f.ExecURL, f.SandboxToken)
		if derr != nil {
			t.Fatalf("fork %d ws dial: %v", i, derr)
		}
		fw := newWSClient(t, c)
		fw.send(execsvc.WSClientFrame{Cmd: []string{"/bin/cat", "/workspace/snap.txt"}, Cwd: "/workspace"})
		ex := fw.readUntilExit(15 * time.Second)
		_ = c.Close()
		if fw.stdout.String() != "snap-content\n" || strVal(ex, "reason") != "exited" {
			t.Errorf("fork %d file content mismatch: stdout=%q exit=%v", i, fw.stdout.String(), ex)
		}
	}
	for _, f := range forks {
		status, body = httpDo(http.MethodDelete, apiTS.URL+"/v1/sandboxes/"+f.ID, nil, apiHeaders)
		if status != 200 {
			t.Fatalf("delete fork %s status=%d body=%s", f.ID, status, body)
		}
	}
	status, body = httpDo(http.MethodDelete, apiTS.URL+"/v1/snapshots/"+snapResp.SnapshotID+"?force=true", nil, apiHeaders)
	if status != 200 || !strings.Contains(string(body), `"state":"deleted"`) {
		t.Fatalf("delete snapshot status=%d body=%s", status, body)
	}
	if mgr.HasSnapshotLayer(snapResp.Snapshot.Digest) {
		t.Errorf("snapshot layer cache not purged after snapshot delete")
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE tenant_quotas SET quotas='{"max_sandboxes":1,"max_vcpu_milli":4000,"max_memory_bytes":2147483648}' WHERE tenant_id='t1'`); err != nil {
		t.Fatal(err)
	}

	// Worker /metrics includes exec metrics.
	status, body = httpDo(http.MethodGet, wTS.URL+"/metrics", nil, nil)
	if status != 200 {
		t.Fatalf("worker /metrics status=%d", status)
	}
	wm := string(body)
	for _, metric := range []string{"airlock_warm_pool_ready", "airlock_exec_total", "airlock_exec_duration_seconds", "airlock_sandboxes_active"} {
		if !strings.Contains(wm, metric) {
			t.Errorf("worker /metrics missing %s", metric)
		}
	}

	// --- Trace connectivity: CP->worker create and worker->CP review share trace ids ---
	allSpans := snapshotSpans()
	hasSharedTrace := func(predA, predB func(name string) bool) bool {
		for _, a := range allSpans {
			if !predA(a.Name) {
				continue
			}
			for _, b := range allSpans {
				if b.TraceID == a.TraceID && predB(b.Name) {
					return true
				}
			}
		}
		return false
	}
	if !hasSharedTrace(func(n string) bool { return n == "POST /v1/sandboxes" }, func(n string) bool { return n == "POST /internal/sandboxes" }) {
		t.Errorf("CP->worker traceparent not connected")
	}
	if !hasSharedTrace(func(n string) bool {
		return strings.HasPrefix(n, "GET /v1/sandboxes/") && strings.HasSuffix(n, "/exec")
	}, func(n string) bool { return n == "POST /internal/review" }) {
		t.Errorf("worker->CP review traceparent not connected")
	}

	// --- Lease expiry: CP marks stopped(worker_lost), old worker fencing destroys local, quota released ---
	cancelAgent()
	select {
	case <-agentDone:
	case <-time.After(3 * time.Second):
		t.Fatal("agent did not stop")
	}
	sb := mgr.sandboxes[sbResp.ID]
	var sbDir, cgPath string
	if sb != nil {
		sbDir = sb.dir
		cgPath = sb.session.Path
	}
	_, err = st.Pool.Exec(ctx, `UPDATE leases SET expires_at = now() - interval '1 second' WHERE sandbox_id=$1`, sbResp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Reap(ctx); err != nil {
		t.Fatalf("Reap: %v", err)
	}
	var lossReason string
	if err := st.Pool.QueryRow(ctx, `SELECT state, COALESCE(exit_reason,'') FROM sandboxes WHERE id=$1`, sbResp.ID).Scan(&sbState, &lossReason); err != nil {
		t.Fatal(err)
	}
	if sbState != "stopped" || lossReason != "worker_lost" {
		t.Fatalf("sandbox state=%q reason=%q after lease expiry, want stopped/worker_lost", sbState, lossReason)
	}
	// Old worker heartbeat gets renewed=[] and destroys its local sandbox (fencing).
	hbresp, err := agent.HeartbeatOnce(context.Background())
	if err != nil {
		t.Fatalf("manual heartbeat: %v", err)
	}
	for _, id := range hbresp.RenewedSandboxIDs {
		if id == sbResp.ID {
			t.Errorf("fenced lease unexpectedly renewed")
		}
	}
	// Local sandbox destroyed, dirs/cgroups gone.
	deadline = time.Now().Add(5 * time.Second)
	for mgr.lookupForTest(sbResp.ID) != nil {
		if time.Now().After(deadline) {
			t.Fatalf("localhost sandbox still exists after fencing")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sbDir != "" {
		if _, err := os.Stat(sbDir); !os.IsNotExist(err) {
			t.Errorf("sandbox dir %s still exists after fencing: %v", sbDir, err)
		}
	}
	if cgPath != "" {
		if _, err := os.Stat(cgPath); !os.IsNotExist(err) {
			t.Errorf("sandbox cgroup %s still exists after fencing: %v", cgPath, err)
		}
	}
	// Quota released: max_sandboxes=1 allows creating a new sandbox.
	// Refresh worker online/warm first.
	if _, err := agent.HeartbeatOnce(context.Background()); err != nil {
		t.Fatalf("refresh heartbeat: %v", err)
	}
	status, body = httpDo(http.MethodPost, apiTS.URL+"/v1/sandboxes", map[string]any{
		"template": "python", "ttl_seconds": 60,
		"resources": map[string]any{"cpu_milli": 1000, "memory_bytes": 128 << 20, "pids_limit": 64, "disk_bytes": 64 << 20},
	}, apiHeaders)
	if status != 201 {
		t.Fatalf("create after fencing (quota release) status=%d body=%s", status, body)
	}
	var sb2 service.SandboxResponse
	_ = json.Unmarshal(body, &sb2)
	httpDo(http.MethodDelete, apiTS.URL+"/v1/sandboxes/"+sb2.ID, nil, apiHeaders)
}

// lookupForTest exposes manager map lookup for the e2e test.
func (m *Manager) lookupForTest(id string) *nativeSandbox {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sandboxes[id]
}
