//go:build integration

package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/internal/control/token"
	"github.com/axliupore/airlock/internal/obs"
	rootstore "github.com/axliupore/airlock/internal/store"
	"github.com/jackc/pgx/v5"
)

const defaultTestDSN = "postgres://postgres:password@127.0.0.1:5432/airlock_test?sslmode=disable"

// TestMain drops the auto-created default test database after the package's
// tests finish so repeated test runs leave no database leftovers. A database
// supplied explicitly through AIRLOCK_TEST_DATABASE_URL is left untouched.
func TestMain(m *testing.M) {
	code := m.Run()
	if os.Getenv("AIRLOCK_TEST_DATABASE_URL") == "" {
		dropOwnedDatabase(defaultTestDSN)
	}
	os.Exit(code)
}

func dropOwnedDatabase(dsn string) {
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

func testDSN() string {
	if v := os.Getenv("AIRLOCK_TEST_DATABASE_URL"); v != "" {
		return v
	}
	return defaultTestDSN
}

func ensureTestDatabase(ctx context.Context, dsn string) error {
	if _, err := store.Open(ctx, dsn); err == nil {
		return nil
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return err
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" {
		return fmt.Errorf("no database name in dsn")
	}
	admin := *u
	admin.Path = "/postgres"
	conn, err := pgx.Connect(ctx, admin.String())
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize())
	if err != nil && !strings.Contains(err.Error(), "already exists") {
		return err
	}
	return nil
}

var allTables = []string{
	"idempotency_keys", "audit_events", "usage_daily", "quota_reservations", "tenant_quotas",
	"decisions", "leases", "approvals", "policies", "snapshots", "execs", "sandboxes",
	"workers", "templates", "api_keys", "tenants",
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := testDSN()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ensureTestDatabase(ctx, dsn); err != nil {
		t.Skipf("Postgres not reachable at %s: %v", dsn, err)
	}
	if err := rootstore.MigrateUp(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Skipf("Postgres open failed: %v", err)
	}
	t.Cleanup(st.Close)
	_, err = st.Pool.Exec(ctx, "TRUNCATE TABLE "+strings.Join(allTables, ", ")+" RESTART IDENTITY CASCADE")
	if err != nil {
		t.Fatalf("truncate: %v", err)
	}
	return st
}

func seedTenantKey(t *testing.T, st *store.Store, tenant string, scopes []string) string {
	t.Helper()
	if err := st.CreateTenant(context.Background(), tenant, tenant); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	key, _, err := st.CreateAPIKey(context.Background(), tenant, scopes)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	return key
}

func seedTemplate(t *testing.T, st *store.Store, name string) {
	t.Helper()
	manifest := fmt.Sprintf(`{"name":%q,"version":"3.12-v1","workdir":"/workspace","env":{"PATH":"/usr/bin:/bin","HOME":"/root"},"resources":{"cpu_milli":1000,"memory_bytes":536870912,"pids_limit":64,"disk_bytes":67108864}}`, name)
	if err := st.UpsertTemplate(context.Background(), name, "3.12-v1", json.RawMessage(manifest)); err != nil {
		t.Fatalf("UpsertTemplate: %v", err)
	}
}

type fakeWorker struct {
	srv        *httptest.Server
	mu         sync.Mutex
	creates    []execsvc.WorkerCreateRequest
	deletes    []deleteCall
	delay      time.Duration
	fail       bool
	deleteFail bool
	gate       chan struct{}
	started    chan struct{}

	snapshotBody  []byte
	putLayers     []string
	deletedLayers []string
	layerErr      error
}

type deleteCall struct {
	ID    string
	Epoch int64
}

func newFakeWorker(t *testing.T) *fakeWorker {
	t.Helper()
	fw := &fakeWorker{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /internal/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			http.Error(w, `{"code":"unauthorized","message":"missing"}`, http.StatusUnauthorized)
			return
		}
		var req execsvc.WorkerCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fw.mu.Lock()
		fw.creates = append(fw.creates, req)
		delay := fw.delay
		fail := fw.fail
		gate := fw.gate
		started := fw.started
		fw.mu.Unlock()
		if started != nil {
			select {
			case started <- struct{}{}:
			default:
			}
		}
		if gate != nil {
			<-gate
		}
		if delay > 0 {
			time.Sleep(delay)
		}
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":"create_failed","message":"simulated worker failure"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(execsvc.WorkerCreateResponse{ID: req.SandboxID, State: "ready"})
	})
	mux.HandleFunc("DELETE /internal/sandboxes/{id}", func(w http.ResponseWriter, r *http.Request) {
		var epoch int64
		_, _ = fmt.Sscanf(r.URL.Query().Get("epoch"), "%d", &epoch)
		fw.mu.Lock()
		fw.deletes = append(fw.deletes, deleteCall{ID: r.PathValue("id"), Epoch: epoch})
		fail := fw.deleteFail
		fw.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":"delete_failed","message":"simulated worker delete failure"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + r.PathValue("id") + `","state":"stopped"}`))
	})
	mux.HandleFunc("POST /internal/sandboxes/{id}/snapshot", func(w http.ResponseWriter, r *http.Request) {
		fw.mu.Lock()
		body := fw.snapshotBody
		if body == nil {
			body = []byte("fake-upper-archive-" + r.PathValue("id"))
		}
		fw.mu.Unlock()
		sum := sha256.Sum256(body)
		w.Header().Set(execsvc.HeaderSnapshotDigest, hex.EncodeToString(sum[:]))
		w.Header().Set(execsvc.HeaderSnapshotSize, fmt.Sprintf("%d", len(body)))
		w.Header().Set("Content-Type", "application/zstd")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("HEAD /internal/snapshot-layers/{digest}", func(w http.ResponseWriter, r *http.Request) {
		d := r.PathValue("digest")
		fw.mu.Lock()
		found := false
		for _, x := range fw.putLayers {
			if x == d {
				found = true
				break
			}
		}
		fw.mu.Unlock()
		if found {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	})
	mux.HandleFunc("PUT /internal/snapshot-layers/{digest}", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		fw.mu.Lock()
		err := fw.layerErr
		if err == nil {
			fw.putLayers = append(fw.putLayers, r.PathValue("digest"))
		}
		fw.mu.Unlock()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":"layer_install_failed","message":"simulated layer error"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"cached":true}`))
	})
	mux.HandleFunc("DELETE /internal/snapshot-layers/{digest}", func(w http.ResponseWriter, r *http.Request) {
		fw.mu.Lock()
		err := fw.layerErr
		if err == nil {
			fw.deletedLayers = append(fw.deletedLayers, r.PathValue("digest"))
		}
		fw.mu.Unlock()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":"layer_delete_failed","message":"simulated layer error"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"removed":true}`))
	})
	fw.srv = httptest.NewServer(mux)
	t.Cleanup(fw.srv.Close)
	return fw
}

func (f *fakeWorker) createCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.creates)
}
func (f *fakeWorker) deleteCalls() []deleteCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]deleteCall(nil), f.deletes...)
}
func (f *fakeWorker) set(fn func(*fakeWorker)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

type testEnv struct {
	st        *store.Store
	signer    *token.Signer
	svc       *service.Service
	api       *httptest.Server
	fake      *fakeWorker
	metrics   *obs.Registry
	bootstrap string
	tenant    string
	apiKey    string
	workerID  string
	workerTok string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st := openTestStore(t)
	pub, priv, err := token.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	signer, err := token.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	fw := newFakeWorker(t)
	metrics := obs.NewRegistry()
	svc := service.New(st, signer, service.NewHTTPWorkerClient(), metrics, service.Config{})
	srv := api.NewServer(svc, api.Config{
		WorkerBootstrapToken: "bootstrap-secret",
		Logger:               slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	env := &testEnv{st: st, signer: signer, svc: svc, api: ts, fake: fw, metrics: metrics, bootstrap: "bootstrap-secret", tenant: "t1"}
	env.apiKey = seedTenantKey(t, st, "t1", []string{"sandbox:rw", "approval:write", "audit:read", "policy:write"})
	seedTemplate(t, st, "python")
	// register + heartbeat fake worker
	env.workerID = "w1"
	env.workerTok = registerWorker(t, env, "w1", fw.srv.URL, map[string]any{
		"cpu_milli": 4000, "memory_bytes": 8 << 30, "max_sandboxes": 20, "templates": []string{"python"},
	}, map[string]int{"python": 1})
	return env
}

type reqOpt func(*http.Request)

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

func doReq(t *testing.T, method, rawurl string, body any, opts ...reqOpt) (int, http.Header, []byte) {
	t.Helper()
	status, hdr, b, err := doReqErr(method, rawurl, body, opts...)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawurl, err)
	}
	return status, hdr, b
}

func doReqErr(method, rawurl string, body any, opts ...reqOpt) (int, http.Header, []byte, error) {
	var rdr io.Reader
	if body != nil {
		var raw []byte
		switch v := body.(type) {
		case []byte:
			raw = v
		case string:
			raw = []byte(v)
		default:
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				return 0, nil, nil, err
			}
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, rawurl, rdr)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, raw, nil
}

func authKey(key string) reqOpt { return withHeader("Authorization", "Bearer "+key) }

func registerWorker(t *testing.T, env *testEnv, id, endpoint string, capacity map[string]any, warm map[string]int) string {
	t.Helper()
	capRaw, _ := json.Marshal(capacity)
	status, _, body := doReq(t, http.MethodPost, env.api.URL+"/internal/workers/register", execsvc.RegisterRequest{
		ID: id, Endpoint: endpoint, Version: "test", Capacity: capRaw,
	}, authKey(env.bootstrap))
	if status != 200 {
		t.Fatalf("register worker status=%d body=%s", status, body)
	}
	var resp execsvc.RegisterResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.PublicKey == "" || resp.InternalToken == "" {
		t.Fatalf("bad register response: %+v", resp)
	}
	claims, err := env.signer.Verifier().Verify(resp.InternalToken)
	if err != nil || claims.Type != token.TypeWorker || claims.WorkerID != id {
		t.Fatalf("worker token invalid: %+v err=%v", claims, err)
	}
	if warm != nil {
		status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/"+id+"/heartbeat", execsvc.HeartbeatRequest{
			Warm: warm, SandboxIDsWithEpoch: map[string]int64{},
		}, authKey(resp.InternalToken))
		if status != 200 {
			t.Fatalf("heartbeat status=%d body=%s", status, body)
		}
	}
	return resp.InternalToken
}

func createSandbox(t *testing.T, env *testEnv, key string, body map[string]any, headers ...map[string]string) (int, http.Header, []byte) {
	t.Helper()
	opts := []reqOpt{authKey(key)}
	for _, h := range headers {
		for k, v := range h {
			opts = append(opts, withHeader(k, v))
		}
	}
	return doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes", body, opts...)
}

func decodeSandboxResp(t *testing.T, body []byte) service.SandboxResponse {
	t.Helper()
	var r service.SandboxResponse
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatalf("decode sandbox resp %s: %v", body, err)
	}
	return r
}

func decodeError(t *testing.T, body []byte) (code, message, requestID string, details map[string]any) {
	t.Helper()
	var eb struct {
		Code      string         `json:"code"`
		Message   string         `json:"message"`
		RequestID string         `json:"request_id"`
		Details   map[string]any `json:"details"`
	}
	if err := json.Unmarshal(body, &eb); err != nil {
		t.Fatalf("decode error body %s: %v", body, err)
	}
	return eb.Code, eb.Message, eb.RequestID, eb.Details
}

func (fw *fakeWorker) SnapshotSandbox(ctx context.Context, endpoint, internalToken, sandboxID string) (string, io.ReadCloser, error) {
	fw.mu.Lock()
	body := fw.snapshotBody
	if body == nil {
		body = []byte("fake-upper-archive-" + sandboxID)
	}
	fw.mu.Unlock()
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), io.NopCloser(bytes.NewReader(body)), nil
}

func (fw *fakeWorker) HasSnapshotLayer(ctx context.Context, endpoint, internalToken, digest string) (bool, error) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	for _, d := range fw.putLayers {
		if d == digest {
			return true, nil
		}
	}
	return false, nil
}

func (fw *fakeWorker) PutSnapshotLayer(ctx context.Context, endpoint, internalToken, digest string, r io.Reader) error {
	_, _ = io.Copy(io.Discard, r)
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.layerErr != nil {
		return fw.layerErr
	}
	fw.putLayers = append(fw.putLayers, digest)
	return nil
}

func (fw *fakeWorker) DeleteSnapshotLayer(ctx context.Context, endpoint, internalToken, digest string) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.layerErr != nil {
		return fw.layerErr
	}
	fw.deletedLayers = append(fw.deletedLayers, digest)
	return nil
}
