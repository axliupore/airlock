//go:build integration

package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/control/service"
	blobpkg "github.com/axliupore/airlock/internal/store/blob"
)

func TestSnapshotForkRefcountQuotaAndGC(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	blobs, err := blobpkg.NewLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env.svc.Blob = blobs

	// Source sandbox.
	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python", "ttl_seconds": 300})
	if status != http.StatusCreated {
		t.Fatalf("create source status=%d body=%s", status, body)
	}
	src := decodeSandboxResp(t, body)

	// Snapshot create API.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes/"+src.ID+"/snapshot",
		map[string]any{"name": "before-analysis"}, authKey(env.apiKey))
	if status != http.StatusCreated {
		t.Fatalf("create snapshot status=%d body=%s", status, body)
	}
	var snapResp struct {
		SnapshotID string           `json:"snapshot_id"`
		Snapshot   service.Snapshot `json:"snapshot"`
	}
	if err := json.Unmarshal(body, &snapResp); err != nil {
		t.Fatalf("decode snapshot %s: %v", body, err)
	}
	snap := snapResp.Snapshot
	if snapResp.SnapshotID == "" || snap.ID != snapResp.SnapshotID || snap.State != "active" || snap.Name != "before-analysis" || snap.Digest == "" || snap.SizeBytes == 0 {
		t.Fatalf("bad snapshot response: %+v", snapResp)
	}
	// Blob + manifest exist in the BlobStore.
	if rc, err := blobs.Open(ctx, blobpkg.ContentKey(snap.Digest)); err != nil {
		t.Fatalf("snapshot blob missing: %v", err)
	} else {
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(data) != "fake-upper-archive-"+src.ID {
			t.Errorf("snapshot blob content=%q", data)
		}
	}
	manifestKey := "snapshots/t1/" + snap.ID + "/manifest.json"
	if rc, err := blobs.Open(ctx, manifestKey); err != nil {
		t.Fatalf("snapshot manifest missing: %v", err)
	} else {
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !strings.Contains(string(data), `"upper_digest":"`+snap.Digest+`"`) {
			t.Errorf("manifest mismatch: %s", data)
		}
	}

	// List includes it.
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/snapshots", nil, authKey(env.apiKey))
	if status != http.StatusOK || !strings.Contains(string(body), snap.ID) {
		t.Fatalf("list snapshots status=%d body=%s", status, body)
	}

	// Quota: max snapshots 1 -> second snapshot rejected 429.
	setQuotas(t, env, "t1", map[string]any{
		"max_sandboxes": 50, "max_vcpu_milli": 100000, "max_memory_bytes": 100 << 30,
		"max_snapshots": 1, "max_snapshot_bytes": 10 << 20,
	})
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes/"+src.ID+"/snapshot", map[string]any{"name": "too-many"}, authKey(env.apiKey))
	if status != http.StatusTooManyRequests || !strings.Contains(string(body), "max_snapshots") {
		t.Fatalf("snapshot quota status=%d body=%s", status, body)
	}
	setQuotas(t, env, "t1", map[string]any{
		"max_sandboxes": 50, "max_vcpu_milli": 100000, "max_memory_bytes": 100 << 30,
		"max_snapshots": 10, "max_snapshot_bytes": 10 << 20,
	})

	// Fork 3 sandboxes.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/snapshots/"+snap.ID+"/fork",
		map[string]any{"count": 3}, authKey(env.apiKey))
	if status != http.StatusCreated {
		t.Fatalf("fork status=%d body=%s", status, body)
	}
	var forked []service.SandboxResponse
	if err := json.Unmarshal(body, &forked); err != nil || len(forked) != 3 {
		t.Fatalf("fork body=%s err=%v", body, err)
	}
	for _, f := range forked {
		if f.ID == "" || f.State != "ready" || f.SandboxToken == "" || f.ExecURL == "" || f.Template != "python" {
			t.Errorf("bad fork sandbox: %+v", f)
		}
	}
	// Refcount = 3; layer uploaded once; worker create requests carry digest.
	var refcount int
	var state string
	if err := env.st.Pool.QueryRow(ctx, `SELECT refcount, state FROM snapshots WHERE id=$1`, snap.ID).Scan(&refcount, &state); err != nil || refcount != 3 || state != "active" {
		t.Fatalf("snapshot refcount=%d state=%q err=%v want 3 active", refcount, state, err)
	}
	env.fake.mu.Lock()
	puts := append([]string(nil), env.fake.putLayers...)
	var digestCreates int
	for _, c := range env.fake.creates {
		if c.SnapshotDigest == snap.Digest {
			digestCreates++
		}
	}
	env.fake.mu.Unlock()
	if len(puts) != 1 || puts[0] != snap.Digest {
		t.Errorf("layer put calls=%v want one %s", puts, snap.Digest)
	}
	if digestCreates != 3 {
		t.Errorf("worker creates with snapshot digest=%d want 3", digestCreates)
	}
	var snapCols int
	if err := env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM sandboxes WHERE snapshot_id=$1`, snap.ID).Scan(&snapCols); err != nil || snapCols != 3 {
		t.Errorf("sandboxes snapshot_id count=%d err=%v", snapCols, err)
	}

	// Quota insufficient -> 429.
	setQuotas(t, env, "t1", map[string]any{
		"max_sandboxes": 2, "max_vcpu_milli": 100000, "max_memory_bytes": 100 << 30,
		"max_snapshots": 10, "max_snapshot_bytes": 10 << 20,
	})
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/snapshots/"+snap.ID+"/fork",
		map[string]any{"count": 1}, authKey(env.apiKey))
	if status != http.StatusTooManyRequests || !strings.Contains(string(body), "quota_exceeded") {
		t.Fatalf("fork quota status=%d body=%s", status, body)
	}
	setQuotas(t, env, "t1", map[string]any{
		"max_sandboxes": 50, "max_vcpu_milli": 100000, "max_memory_bytes": 100 << 30,
		"max_snapshots": 10, "max_snapshot_bytes": 10 << 20,
	})

	// Concurrent fork limit: two in flight, third gets 429 fork_in_progress.
	// Give the fake worker headroom beyond the 4 already-active sandboxes.
	if _, err := env.st.Pool.Exec(ctx, `UPDATE workers SET capacity='{"cpu_milli":100000,"memory_bytes":107374182400,"max_sandboxes":50,"templates":["python"]}', last_heartbeat=now() WHERE id='w1'`); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	env.fake.set(func(f *fakeWorker) { f.gate = gate })
	beforeCreates := env.fake.createCount()
	type forkDone struct {
		idx    int
		status int
		body   []byte
	}
	done := make(chan forkDone, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			st, _, b := doReq(t, http.MethodPost, env.api.URL+"/v1/snapshots/"+snap.ID+"/fork",
				map[string]any{"count": 1}, authKey(env.apiKey))
			done <- forkDone{idx: i, status: st, body: b}
		}(i)
	}
	deadline := time.Now().Add(5 * time.Second)
	for env.fake.createCount() < beforeCreates+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if env.fake.createCount() < beforeCreates+2 {
		var got []forkDone
		for len(got) < 2 {
			select {
			case d := <-done:
				got = append(got, d)
				continue
			default:
			}
			break
		}
		t.Fatalf("two concurrent forks did not reach worker create (before=%d now=%d finished=%+v)", beforeCreates, env.fake.createCount(), got)
	}
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/snapshots/"+snap.ID+"/fork",
		map[string]any{"count": 1}, authKey(env.apiKey))
	if status != http.StatusTooManyRequests || !strings.Contains(string(body), "fork_in_progress") {
		t.Fatalf("third concurrent fork status=%d body=%s", status, body)
	}
	close(gate)
	extraIDs := []string{}
	for i := 0; i < 2; i++ {
		d := <-done
		if d.status != http.StatusCreated {
			t.Fatalf("concurrent fork %d status=%d body=%s", d.idx, d.status, d.body)
		}
		var sbs []service.SandboxResponse
		_ = json.Unmarshal(d.body, &sbs)
		for _, sb := range sbs {
			extraIDs = append(extraIDs, sb.ID)
		}
	}
	for _, id := range extraIDs {
		if st, _, b := doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+id, nil, authKey(env.apiKey)); st != 200 {
			t.Fatalf("delete extra fork status=%d body=%s", st, b)
		}
	}
	// refcount back to 3 after deleting the 2 extras.
	if err := env.st.Pool.QueryRow(ctx, `SELECT refcount FROM snapshots WHERE id=$1`, snap.ID).Scan(&refcount); err != nil || refcount != 3 {
		t.Fatalf("refcount after extra fork delete=%d err=%v want 3", refcount, err)
	}

	// Delete active snapshot without force is rejected while forks exist.
	status, _, body = doReq(t, http.MethodDelete, env.api.URL+"/v1/snapshots/"+snap.ID, nil, authKey(env.apiKey))
	if status != http.StatusConflict || !strings.Contains(string(body), "snapshot_in_use") {
		t.Fatalf("delete in-use snapshot status=%d body=%s", status, body)
	}
	// Force tombstone -> deleting, fork rejected.
	status, _, body = doReq(t, http.MethodDelete, env.api.URL+"/v1/snapshots/"+snap.ID+"?force=true", nil, authKey(env.apiKey))
	if status != http.StatusOK || !strings.Contains(string(body), `"state":"deleting"`) {
		t.Fatalf("force delete status=%d body=%s", status, body)
	}
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/snapshots/"+snap.ID+"/fork", map[string]any{"count": 1}, authKey(env.apiKey))
	if status != http.StatusConflict || !strings.Contains(string(body), "snapshot_not_active") {
		t.Fatalf("fork deleting snapshot status=%d body=%s", status, body)
	}
	// Delete the 3 forked sandboxes -> refcount 0.
	for _, f := range forked {
		status, _, b := doReq(t, http.MethodDelete, env.api.URL+"/v1/sandboxes/"+f.ID, nil, authKey(env.apiKey))
		if status != http.StatusOK {
			t.Fatalf("delete fork %s status=%d body=%s", f.ID, status, b)
		}
	}
	if err := env.st.Pool.QueryRow(ctx, `SELECT refcount FROM snapshots WHERE id=$1`, snap.ID).Scan(&refcount); err != nil || refcount != 0 {
		t.Fatalf("refcount after fork delete=%d err=%v want 0", refcount, err)
	}
	// Reconcile layer GC reports stale cached layers for delete.
	reconcileReq := map[string]any{"cached_layers": []string{snap.Digest, strings.Repeat("a", 64)}}
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/internal/workers/w1/reconcile", reconcileReq, authKey(env.workerTok))
	if status != http.StatusOK || !strings.Contains(string(body), strings.Repeat("a", 64)) {
		t.Fatalf("reconcile delete_layers status=%d body=%s", status, body)
	}
	// Reap after grace -> snapshot deleted, blob + manifest gone, worker layer purge called.
	if _, err := env.st.Pool.Exec(ctx, `UPDATE snapshots SET delete_requested_at = now() - interval '1 hour' WHERE id=$1`, snap.ID); err != nil {
		t.Fatal(err)
	}
	rep, err := env.svc.Reap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.SnapshotsDeleted < 1 {
		t.Errorf("Reap snapshots_deleted=%d want >=1", rep.SnapshotsDeleted)
	}
	if err := env.st.Pool.QueryRow(ctx, `SELECT state, refcount FROM snapshots WHERE id=$1`, snap.ID).Scan(&state, &refcount); err != nil || state != "deleted" || refcount != 0 {
		t.Fatalf("snapshot after GC state=%q refcount=%d err=%v", state, refcount, err)
	}
	if _, err := blobs.Stat(ctx, blobpkg.ContentKey(snap.Digest)); err == nil {
		t.Errorf("snapshot blob still exists after GC")
	}
	if _, err := blobs.Stat(ctx, manifestKey); err == nil {
		t.Errorf("snapshot manifest still exists after GC")
	}
	env.fake.mu.Lock()
	deletedLayers := append([]string(nil), env.fake.deletedLayers...)
	env.fake.mu.Unlock()
	foundDeleted := false
	for _, d := range deletedLayers {
		if d == snap.Digest {
			foundDeleted = true
		}
	}
	if !foundDeleted {
		t.Errorf("worker delete snapshot layer not called: %v", deletedLayers)
	}
	// List excludes deleted by default; include_deleted shows tombstone.
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/snapshots", nil, authKey(env.apiKey))
	if status != http.StatusOK || strings.Contains(string(body), snap.ID) {
		t.Errorf("deleted snapshot still listed: %s", body)
	}
	status, _, body = doReq(t, http.MethodGet, env.api.URL+"/v1/snapshots?include_deleted=1", nil, authKey(env.apiKey))
	if status != http.StatusOK || !strings.Contains(string(body), `"state":"deleted"`) {
		t.Errorf("deleted tombstone missing: %s", body)
	}
	// Fork deleted snapshot rejected.
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/snapshots/"+snap.ID+"/fork", map[string]any{"count": 1}, authKey(env.apiKey))
	if status != http.StatusConflict {
		t.Errorf("fork deleted snapshot status=%d body=%s", status, body)
	}
}

func TestSnapshotFailurePaths(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	blobs, _ := blobpkg.NewLocal(t.TempDir())
	env.svc.Blob = blobs
	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", status, body)
	}
	src := decodeSandboxResp(t, body)
	// Snapshot with max_snapshot_bytes too small: blob/manifest cleaned up.
	setQuotas(t, env, "t1", map[string]any{"max_snapshot_bytes": 4, "max_snapshots": 10})
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes/"+src.ID+"/snapshot", map[string]any{}, authKey(env.apiKey))
	if status != http.StatusTooManyRequests || !strings.Contains(string(body), "max_snapshot_bytes") {
		t.Fatalf("snapshot bytes quota status=%d body=%s", status, body)
	}
	var snapCount int
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM snapshots WHERE tenant_id='t1'`).Scan(&snapCount)
	if snapCount != 0 {
		t.Errorf("snapshot rows left after quota failure: %d", snapCount)
	}
	// Snapshot nonexistent sandbox -> 404.
	status, _, _ = doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes/sb_missing/snapshot", map[string]any{}, authKey(env.apiKey))
	if status != http.StatusNotFound {
		t.Errorf("snapshot missing sandbox status=%d", status)
	}
	// Fork count > max -> 400.
	setQuotas(t, env, "t1", map[string]any{"max_snapshot_bytes": 10 << 20})
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes/"+src.ID+"/snapshot", map[string]any{}, authKey(env.apiKey))
	if status != http.StatusCreated {
		t.Fatalf("snapshot create status=%d body=%s", status, body)
	}
	var sr struct {
		SnapshotID string `json:"snapshot_id"`
	}
	_ = json.Unmarshal(body, &sr)
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/snapshots/"+sr.SnapshotID+"/fork", map[string]any{"count": 99}, authKey(env.apiKey))
	if status != http.StatusBadRequest {
		t.Errorf("fork count cap status=%d body=%s", status, body)
	}
}

func TestSnapshotForkCrashRecovery(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	blobs, _ := blobpkg.NewLocal(t.TempDir())
	env.svc.Blob = blobs
	status, _, body := createSandbox(t, env, env.apiKey, map[string]any{"template": "python"})
	if status != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", status, body)
	}
	src := decodeSandboxResp(t, body)
	status, _, body = doReq(t, http.MethodPost, env.api.URL+"/v1/sandboxes/"+src.ID+"/snapshot", map[string]any{"name": "crash"}, authKey(env.apiKey))
	if status != http.StatusCreated {
		t.Fatalf("snapshot status=%d body=%s", status, body)
	}
	var snapResp struct {
		SnapshotID string `json:"snapshot_id"`
	}
	_ = json.Unmarshal(body, &snapResp)

	// Simulate a CP crash mid-fork after inserting the creating sandbox row,
	// reservation, lease and idempotency key but before worker creation.
	const forkID = "sb_crash_fork"
	spec := `{"id":"sb_crash_fork","tenant":"t1","template":"python","tier":"native","resources":{"cpu_milli":1000,"memory_bytes":134217728,"pids_limit":64,"disk_bytes":67108864}}`
	if _, err := env.st.Pool.Exec(ctx, `INSERT INTO sandboxes
		(id, tenant_id, template, tier, state, worker_id, spec, created_at, updated_at, snapshot_id)
		VALUES ($1,'t1','python','native','creating','w1',$2, now() - interval '1 hour', now() - interval '1 hour', $3)`,
		forkID, []byte(spec), snapResp.SnapshotID); err != nil {
		t.Fatal(err)
	}
	// Trigger incremented refcount for the creating fork row.
	var refcount int
	if err := env.st.Pool.QueryRow(ctx, `SELECT refcount FROM snapshots WHERE id=$1`, snapResp.SnapshotID).Scan(&refcount); err != nil || refcount != 1 {
		t.Fatalf("refcount after simulated fork insert=%d err=%v want 1", refcount, err)
	}
	if _, err := env.st.Pool.Exec(ctx, `INSERT INTO leases (sandbox_id, worker_id, epoch, expires_at, renewed_at)
		VALUES ($1,'w1',1, now() - interval '1 hour', now() - interval '1 hour')`, forkID); err != nil {
		t.Fatal(err)
	}
	if _, err := env.st.Pool.Exec(ctx, `INSERT INTO quota_reservations (id, tenant_id, kind, dimensions, expires_at)
		VALUES ('qres_crash_fork','t1','fork','{"sandboxes":1,"vcpu_milli":1000,"memory_bytes":134217728}', now() - interval '1 minute')`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.st.Pool.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id, key, state, created_at, updated_at, expires_at)
		VALUES ('t1','idem-crash-fork','pending', now() - interval '1 hour', now() - interval '1 hour', now() + interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	rep, err := env.svc.Reap(ctx)
	if err != nil {
		t.Fatalf("Reap: %v", err)
	}
	var state, exitReason string
	if err := env.st.Pool.QueryRow(ctx, `SELECT state, COALESCE(exit_reason,'') FROM sandboxes WHERE id=$1`, forkID).Scan(&state, &exitReason); err != nil {
		t.Fatal(err)
	}
	if state != "failed" || exitReason != "create_timeout" {
		t.Errorf("creating fork after Reap state=%q reason=%q want failed/create_timeout", state, exitReason)
	}
	if err := env.st.Pool.QueryRow(ctx, `SELECT refcount FROM snapshots WHERE id=$1`, snapResp.SnapshotID).Scan(&refcount); err != nil || refcount != 0 {
		t.Errorf("refcount after Reap=%d err=%v want 0 (creating->failed must decrement)", refcount, err)
	}
	var resCount int
	_ = env.st.Pool.QueryRow(ctx, `SELECT count(*) FROM quota_reservations WHERE id='qres_crash_fork'`).Scan(&resCount)
	if resCount != 0 {
		t.Errorf("expired quota reservation not reaped")
	}
	var idemState string
	_ = env.st.Pool.QueryRow(ctx, `SELECT state FROM idempotency_keys WHERE tenant_id='t1' AND key='idem-crash-fork'`).Scan(&idemState)
	if idemState != "expired" {
		t.Errorf("pending idempotency key state=%q want expired", idemState)
	}
	if rep.CreatingTimedOut == nil || len(rep.CreatingTimedOut) == 0 {
		t.Errorf("Reap report missing creating_timed_out: %+v", rep)
	}
	// Snapshot can now be deleted normally (refcount back to 0) and GC clears blobs.
	status, _, body = doReq(t, http.MethodDelete, env.api.URL+"/v1/snapshots/"+snapResp.SnapshotID, nil, authKey(env.apiKey))
	if status != http.StatusOK || !strings.Contains(string(body), `"state":"deleted"`) {
		t.Fatalf("delete recovered snapshot status=%d body=%s", status, body)
	}
}
