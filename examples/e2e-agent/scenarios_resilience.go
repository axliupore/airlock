package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/axliupore/airlock/pkg/client"
)

// scenConcurrencyRaces exercises concurrent mutations and races: parallel exec,
// concurrent delete, delete vs exec, idempotent create race, token renew race
// and concurrent forks.
func scenConcurrencyRaces(ctx context.Context, a *Agent) error {
	// --- parallel exec on one sandbox ---
	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}
	const nExec = 12
	var mu sync.Mutex
	okExec := 0
	var failDetails []string
	var wg sync.WaitGroup
	for i := 0; i < nExec; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"python3", "-c", fmt.Sprintf("print('parallel-%d')", i)}, TimeoutMS: 30000})
			mu.Lock()
			defer mu.Unlock()
			if xerr == nil && res.ExitCode == 0 && strings.TrimSpace(res.Stdout) == fmt.Sprintf("parallel-%d", i) {
				okExec++
			} else {
				failDetails = append(failDetails, fmt.Sprintf("%d:%v exit=%d out=%q", i, xerr, res.ExitCode, truncate(res.Stdout, 60)))
			}
		}()
	}
	wg.Wait()
	a.Check("12 concurrent execs on one sandbox all succeed with isolated output", okExec == nExec, "ok=%d/%d failures=%v", okExec, nExec, failDetails)

	// --- concurrent delete of the same sandbox (idempotent, no 5xx) ---
	delSB, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}
	const nDel = 6
	delStatuses := make([]int, nDel)
	delCodes := make([]string, nDel)
	for i := 0; i < nDel; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, rerr := a.raw(ctx, http.MethodDelete, "/v1/sandboxes/"+delSB.ID, a.cfg.APIKey, nil, nil)
			if rerr != nil {
				delStatuses[i] = -1
				delCodes[i] = rerr.Error()
				return
			}
			delStatuses[i] = resp.Status
			delCodes[i] = resp.code()
		}()
	}
	wg.Wait()
	all200 := true
	for i, st := range delStatuses {
		if st != 200 {
			all200 = false
		}
		_ = i
	}
	got, gerr := a.cli.GetSandbox(ctx, delSB.ID)
	a.Check("concurrent DELETE on one sandbox returns 200 for all callers", all200, "statuses=%v codes=%v", delStatuses, delCodes)
	a.Check("sandbox is stopped after concurrent deletes", gerr == nil && got.State == "stopped", "err=%v state=%s", gerr, got.State)

	// --- delete while an exec is running ---
	raceSB, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}
	execDone := make(chan error, 1)
	go func() {
		_, xerr := a.cli.Exec(ctx, raceSB, client.ExecOptions{Cmd: []string{"python3", "-c", "import time; time.sleep(3); print('finished')"}, TimeoutMS: 20000})
		execDone <- xerr
	}()
	time.Sleep(400 * time.Millisecond)
	delStart := time.Now()
	derr := a.cli.DeleteSandbox(ctx, raceSB.ID)
	delDur := time.Since(delStart)
	select {
	case <-execDone:
	case <-time.After(15 * time.Second):
		return fmt.Errorf("exec did not return after sandbox deletion")
	}
	got, gerr = a.cli.GetSandbox(ctx, raceSB.ID)
	a.Check("delete during running exec succeeds and stops sandbox", derr == nil && delDur < 10*time.Second && gerr == nil && got.State == "stopped", "derr=%v dur=%s gerr=%v state=%s", derr, delDur.Round(time.Millisecond), gerr, got.State)

	// --- concurrent idempotent create with the same key ---
	key := fmt.Sprintf("e2e-race-idem-%d", time.Now().UnixNano())
	body := map[string]any{"template": a.cfg.Template, "ttl_seconds": 120}
	const nCreate = 6
	type createOutcome struct {
		status int
		id     string
		code   string
	}
	outcomes := make([]createOutcome, nCreate)
	for i := 0; i < nCreate; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, rerr := a.raw(ctx, http.MethodPost, "/v1/sandboxes", a.cfg.APIKey, body, map[string]string{"Idempotency-Key": key})
			if rerr != nil {
				outcomes[i] = createOutcome{status: -1, code: rerr.Error()}
				return
			}
			var s client.Sandbox
			_ = resp.decode(&s)
			outcomes[i] = createOutcome{status: resp.Status, id: s.ID, code: resp.code()}
		}()
	}
	wg.Wait()
	createdIDs := map[string]bool{}
	conflicts, unexpected := 0, 0
	for _, o := range outcomes {
		switch o.status {
		case 201:
			createdIDs[o.id] = true
		case 409:
			if o.code == "idempotency_in_progress" {
				conflicts++
			} else {
				unexpected++
			}
		default:
			unexpected++
		}
	}
	a.Check("concurrent same-key creates yield one sandbox id", len(createdIDs) == 1 && unexpected == 0, "ids=%v conflicts=%d unexpected=%d outcomes=%+v", createdIDs, conflicts, unexpected, outcomes)
	var winnerID string
	for id := range createdIDs {
		winnerID = id
	}
	if winnerID != "" {
		a.trackSandbox(a.cli, winnerID)
	}
	// Retry after completion must replay the same id (201).
	retryResp, err := a.raw(ctx, http.MethodPost, "/v1/sandboxes", a.cfg.APIKey, body, map[string]string{"Idempotency-Key": key})
	if err != nil {
		return err
	}
	var replayed client.Sandbox
	_ = retryResp.decode(&replayed)
	a.Check("retry after concurrent create replays the same sandbox", retryResp.Status == 201 && replayed.ID == winnerID && replayed.SandboxToken != "", "status=%d id=%s want=%s", retryResp.Status, replayed.ID, winnerID)

	// --- concurrent token renew ---
	tokSB, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}
	const nRenew = 8
	tokens := make([]string, nRenew)
	renewStatuses := make([]int, nRenew)
	for i := 0; i < nRenew; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, rerr := a.raw(ctx, http.MethodPost, "/v1/sandboxes/"+tokSB.ID+"/token", a.cfg.APIKey, nil, nil)
			if rerr != nil {
				renewStatuses[i] = -1
				return
			}
			renewStatuses[i] = resp.Status
			var tr struct {
				SandboxToken string `json:"sandbox_token"`
			}
			_ = resp.decode(&tr)
			tokens[i] = tr.SandboxToken
		}()
	}
	wg.Wait()
	renewOK := 0
	for i, st := range renewStatuses {
		if st == 200 && tokens[i] != "" {
			renewOK++
		}
	}
	a.Check("8 concurrent token renewals all succeed", renewOK == nRenew, "ok=%d statuses=%v", renewOK, renewStatuses)
	if renewOK > 0 {
		sb2 := tokSB
		for i, tok := range tokens {
			if tok != "" {
				sb2.SandboxToken = tok
				_ = i
				break
			}
		}
		res, xerr := a.cli.Exec(ctx, sb2, client.ExecOptions{Cmd: []string{"echo", "renewed-race"}, TimeoutMS: 15000})
		a.Check("token from concurrent renew works for exec", xerr == nil && strings.TrimSpace(res.Stdout) == "renewed-race", "err=%v stdout=%q", xerr, res.Stdout)
	}

	// --- concurrent forks of the same snapshot ---
	base, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}
	if err := a.cli.WriteFile(ctx, base.ID, "/workspace/fork.txt", []byte("fork-base\n"), "0644"); err != nil {
		return err
	}
	snap, err := a.cli.CreateSnapshot(ctx, base.ID, "race-fork-snap")
	if err != nil {
		return err
	}
	a.trackSnapshot(snap.ID)
	const nFork = 4
	forkStatuses := make([]int, nFork)
	forkCodes := make([]string, nFork)
	var forkMu sync.Mutex
	forkIDs := []string{}
	for i := 0; i < nFork; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, rerr := a.raw(ctx, http.MethodPost, "/v1/snapshots/"+snap.ID+"/fork", a.cfg.APIKey, map[string]any{"count": 1}, nil)
			if rerr != nil {
				forkStatuses[i] = -1
				forkCodes[i] = rerr.Error()
				return
			}
			forkStatuses[i] = resp.Status
			forkCodes[i] = resp.code()
			if resp.Status == 201 {
				var sbs []client.Sandbox
				_ = resp.decode(&sbs)
				forkMu.Lock()
				for _, s := range sbs {
					forkIDs = append(forkIDs, s.ID)
				}
				forkMu.Unlock()
			}
		}()
	}
	wg.Wait()
	created, limited, bad := 0, 0, 0
	for i, st := range forkStatuses {
		switch st {
		case 201:
			created++
		case 429:
			if forkCodes[i] == "fork_in_progress" {
				limited++
			} else {
				bad++
			}
		default:
			bad++
		}
	}
	for _, id := range forkIDs {
		a.trackSandbox(a.cli, id)
	}
	a.Check("concurrent forks either succeed or return 429 fork_in_progress", created >= 1 && bad == 0 && created+limited == nFork && len(forkIDs) == created, "created=%d limited=%d bad=%d ids=%d statuses=%v codes=%v", created, limited, bad, len(forkIDs), forkStatuses, forkCodes)
	return nil
}

// scenQuotaDimensions verifies every quota dimension on dedicated tenants:
//
//	AIRLOCK_QUOTA_API_KEY (t3): max_sandboxes=2, max_vcpu_milli=2000,
//	  max_memory_bytes=314572800, max_snapshots=5, max_snapshot_bytes=10000,
//	  egress_bytes_per_day=200, exec_per_min=10000
//	AIRLOCK_EXEC_QUOTA_API_KEY (t4): exec_per_min=5 (other dimensions default)
//
// Both keys have scopes sandbox:rw,approval:write,audit:read,policy:write.
func scenQuotaDimensions(ctx context.Context, a *Agent) error {
	if a.quota == nil {
		return skipf("AIRLOCK_QUOTA_API_KEY not set")
	}
	if a.execQuota == nil {
		return skipf("AIRLOCK_EXEC_QUOTA_API_KEY not set")
	}
	q := a.quota
	quotaErr := func(err error) (int, string, map[string]any) {
		var ae *client.APIError
		if errors.As(err, &ae) {
			return ae.Status, ae.Code, ae.Details
		}
		return 0, "", nil
	}
	dimOf := func(details map[string]any) string {
		if details == nil {
			return ""
		}
		return asString(details["dimension"])
	}
	cleanupQuota := func() {
		// Delete all active quota-tenant sandboxes and wait for quota release.
		list, err := q.ListSandboxes(ctx)
		if err != nil {
			return
		}
		for _, sb := range list {
			if sb.State == "ready" || sb.State == "running" || sb.State == "creating" || sb.State == "stopping" {
				_ = q.DeleteSandbox(ctx, sb.ID)
			}
		}
	}

	// --- max_vcpu_milli ---
	cleanupQuota()
	sbCPU, err := a.createSandboxWith(ctx, q, client.CreateSandboxOptions{TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 1500, "memory_bytes": 100 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	if err != nil {
		return fmt.Errorf("quota vcpu baseline create: %w", err)
	}
	_, err = q.CreateSandbox(ctx, client.CreateSandboxOptions{Template: a.cfg.Template, TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 600, "memory_bytes": 100 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	st, code, details := quotaErr(err)
	a.Check("max_vcpu_milli rejects create above limit with 429 quota_exceeded", st == 429 && code == "quota_exceeded" && dimOf(details) == "max_vcpu_milli", "status=%d code=%s details=%v", st, code, details)
	_ = q.DeleteSandbox(ctx, sbCPU.ID)
	cleanupQuota()

	// --- max_memory_bytes ---
	time.Sleep(300 * time.Millisecond)
	sbMem, err := a.createSandboxWith(ctx, q, client.CreateSandboxOptions{TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 500, "memory_bytes": 200 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	if err != nil {
		return fmt.Errorf("quota mem baseline create: %w", err)
	}
	_, err = q.CreateSandbox(ctx, client.CreateSandboxOptions{Template: a.cfg.Template, TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 500, "memory_bytes": 200 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	st, code, details = quotaErr(err)
	a.Check("max_memory_bytes rejects create above limit with 429 quota_exceeded", st == 429 && code == "quota_exceeded" && dimOf(details) == "max_memory_bytes", "status=%d code=%s details=%v", st, code, details)
	_ = q.DeleteSandbox(ctx, sbMem.ID)
	cleanupQuota()

	// --- max_sandboxes + concurrent admission ---
	time.Sleep(300 * time.Millisecond)
	sbBox1, err := a.createSandboxWith(ctx, q, client.CreateSandboxOptions{TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 500, "memory_bytes": 64 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	if err != nil {
		return fmt.Errorf("quota sandbox baseline 1 create: %w", err)
	}
	sbBox2, err := a.createSandboxWith(ctx, q, client.CreateSandboxOptions{TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 500, "memory_bytes": 64 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	if err != nil {
		return fmt.Errorf("quota sandbox baseline 2 create: %w", err)
	}
	_, err = q.CreateSandbox(ctx, client.CreateSandboxOptions{Template: a.cfg.Template, TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 500, "memory_bytes": 64 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	st, code, details = quotaErr(err)
	a.Check("max_sandboxes rejects create above limit with 429 quota_exceeded", st == 429 && code == "quota_exceeded" && dimOf(details) == "max_sandboxes", "status=%d code=%s details=%v", st, code, details)
	// Tenant isolation: t1 can still create while t3 is at quota.
	if _, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 60}); err != nil {
		return fmt.Errorf("t1 create during t3 quota saturation: %w", err)
	}
	_ = q.DeleteSandbox(ctx, sbBox1.ID)
	_ = q.DeleteSandbox(ctx, sbBox2.ID)
	cleanupQuota()
	time.Sleep(300 * time.Millisecond)

	// Parallel burst of 5 creates: exactly 2 admitted, 3 rejected.
	const burst = 5
	burstStatuses := make([]int, burst)
	burstDims := make([]string, burst)
	var burstMu sync.Mutex
	var burstIDs []string
	var wg sync.WaitGroup
	for i := 0; i < burst; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			sb, err := q.CreateSandbox(ctx, client.CreateSandboxOptions{Template: a.cfg.Template, TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 500, "memory_bytes": 64 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
			if err == nil {
				burstStatuses[i] = 201
				burstMu.Lock()
				burstIDs = append(burstIDs, sb.ID)
				burstMu.Unlock()
				return
			}
			st, _, details := quotaErr(err)
			burstStatuses[i] = st
			burstMu.Lock()
			burstDims[i] = dimOf(details)
			burstMu.Unlock()
		}()
	}
	wg.Wait()
	okBurst, rejBurst, otherBurst := 0, 0, 0
	for i, st := range burstStatuses {
		switch st {
		case 201:
			okBurst++
		case 429:
			if burstDims[i] == "max_sandboxes" {
				rejBurst++
			} else {
				otherBurst++
			}
		default:
			otherBurst++
		}
	}
	for _, id := range burstIDs {
		a.trackSandbox(q, id)
	}
	a.Check("parallel create burst admits exactly quota (2) and rejects rest with max_sandboxes", okBurst == 2 && rejBurst == 3 && otherBurst == 0, "ok=%d rejected=%d other=%d statuses=%v dims=%v", okBurst, rejBurst, otherBurst, burstStatuses, burstDims)
	list, lerr := q.ListSandboxes(ctx)
	activeQ := 0
	for _, sb := range list {
		if sb.State == "ready" || sb.State == "running" || sb.State == "creating" || sb.State == "stopping" {
			activeQ++
		}
	}
	a.Check("quota tenant active sandbox count equals quota after burst", lerr == nil && activeQ == 2, "err=%v active=%d", lerr, activeQ)
	for _, id := range burstIDs {
		_ = q.DeleteSandbox(ctx, id)
	}
	cleanupQuota()
	time.Sleep(300 * time.Millisecond)

	// --- snapshot quotas (max_snapshots=5, max_snapshot_bytes=10000) ---
	sbSnap, err := a.createSandboxWith(ctx, q, client.CreateSandboxOptions{TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 500, "memory_bytes": 64 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	if err != nil {
		return fmt.Errorf("quota snapshot baseline create: %w", err)
	}
	if err := q.WriteFile(ctx, sbSnap.ID, "/workspace/small.txt", []byte("quota-snapshot\n"), "0644"); err != nil {
		return err
	}
	snap1, err := q.CreateSnapshot(ctx, sbSnap.ID, "q-snap-1")
	if err != nil {
		return fmt.Errorf("quota snapshot 1: %w", err)
	}
	a.trackSnapshotWith(q, snap1.ID)
	// Write incompressible data so the next snapshot exceeds max_snapshot_bytes.
	random := make([]byte, 32<<10)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	if err := q.WriteFile(ctx, sbSnap.ID, "/workspace/big.bin", random, "0644"); err != nil {
		return err
	}
	_, err = q.CreateSnapshot(ctx, sbSnap.ID, "q-snap-bytes")
	st, code, details = quotaErr(err)
	a.Check("max_snapshot_bytes rejects snapshot above byte quota with 429", st == 429 && code == "quota_exceeded" && dimOf(details) == "max_snapshot_bytes", "status=%d code=%s details=%v", st, code, details)
	if err := q.DeleteSnapshot(ctx, snap1.ID, true); err != nil {
		return fmt.Errorf("delete quota snapshot: %w", err)
	}
	// Wait until the deleted snapshot no longer counts against the quota.
	deadline := time.Now().Add(15 * time.Second)
	deleted := false
	for time.Now().Before(deadline) {
		resp, rerr := a.raw(ctx, http.MethodGet, "/v1/snapshots?include_deleted=1", a.cfg.QuotaKey, nil, nil)
		if rerr == nil && resp.Status == 200 {
			var out struct {
				Snapshots []client.Snapshot `json:"snapshots"`
			}
			_ = resp.decode(&out)
			for _, s := range out.Snapshots {
				if s.ID == snap1.ID && s.State == "deleted" {
					deleted = true
				}
			}
		}
		if deleted {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	a.Check("deleted snapshot releases snapshot quota accounting", deleted, "deleted=%v", deleted)
	_ = q.DeleteSandbox(ctx, sbSnap.ID)
	cleanupQuota()
	time.Sleep(300 * time.Millisecond)

	// Snapshot count quota on a clean sandbox with only a small file.
	sbCount, err := a.createSandboxWith(ctx, q, client.CreateSandboxOptions{TTLSeconds: 180, Resources: map[string]any{"cpu_milli": 500, "memory_bytes": 64 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	if err != nil {
		return fmt.Errorf("quota snapshot-count baseline create: %w", err)
	}
	if err := q.WriteFile(ctx, sbCount.ID, "/workspace/small.txt", []byte("count-quota\n"), "0644"); err != nil {
		return err
	}
	countOK := 0
	for i := 0; i < 5; i++ {
		sn, serr := q.CreateSnapshot(ctx, sbCount.ID, fmt.Sprintf("q-count-%d", i))
		if serr != nil {
			break
		}
		countOK++
		a.trackSnapshotWith(q, sn.ID)
	}
	_, err = q.CreateSnapshot(ctx, sbCount.ID, "q-count-over")
	st, code, details = quotaErr(err)
	a.Check("max_snapshots allows 5 snapshots then rejects the 6th with 429", countOK == 5 && st == 429 && code == "quota_exceeded" && dimOf(details) == "max_snapshots", "created=%d status=%d code=%s details=%v", countOK, st, code, details)
	_ = q.DeleteSandbox(ctx, sbCount.ID)
	// Delete quota snapshots synchronously so later runs start clean.
	respSnaps, _ := a.raw(ctx, http.MethodGet, "/v1/snapshots?include_deleted=1", a.cfg.QuotaKey, nil, nil)
	if respSnaps != nil && respSnaps.Status == 200 {
		var out struct {
			Snapshots []client.Snapshot `json:"snapshots"`
		}
		_ = respSnaps.decode(&out)
		for _, s := range out.Snapshots {
			if strings.HasPrefix(s.Name, "q-") && s.State != "deleted" {
				_ = q.DeleteSnapshot(ctx, s.ID, true)
			}
		}
	}
	cleanupQuota()
	time.Sleep(500 * time.Millisecond)

	// --- egress daily byte quota (200 bytes/day) ---
	restoreQ, err := a.withTempPolicy(ctx, a.cfg.QuotaKey, func(doc map[string]any) error {
		egress := asMap(doc["egress"])
		if egress == nil {
			egress = map[string]any{}
			doc["egress"] = egress
		}
		egress["default"] = "deny"
		egress["allow_hosts"] = []any{"1.1.1.1"}
		egress["allowed_ports"] = []any{80, 443}
		return nil
	})
	if err != nil {
		return err
	}
	sbEgress, err := a.createSandboxWith(ctx, q, client.CreateSandboxOptions{TTLSeconds: 180, Network: map[string]any{"mode": "proxy"}, Resources: map[string]any{"cpu_milli": 500, "memory_bytes": 64 << 20, "pids_limit": 64, "disk_bytes": 64 << 20}})
	if err != nil {
		restoreQ()
		return fmt.Errorf("quota egress sandbox: %w", err)
	}
	targets := []map[string]any{
		{"name": "first", "target": "http://1.1.1.1/", "host": "1.1.1.1"},
		{"name": "second", "target": "http://1.1.1.1/", "host": "1.1.1.1"},
		{"name": "third", "target": "http://1.1.1.1/", "host": "1.1.1.1"},
	}
	res, perr := runProxyProbe(ctx, a, q, sbEgress, targets)
	quotaDenied := false
	for _, r := range res {
		if r.Status == 429 && strings.Contains(r.Head, "quota_exceeded") {
			quotaDenied = true
		}
	}
	a.Check("egress_bytes_per_day quota returns 429 quota_exceeded once budget is spent", perr == nil && quotaDenied, "err=%v results=%+v", perr, res)
	deadline = time.Now().Add(10 * time.Second)
	quotaAudit := false
	for time.Now().Before(deadline) {
		evs, _ := q.ListAudit(ctx, sbEgress.ID, "egress_denied")
		for _, ev := range evs {
			if strings.Contains(string(ev.Payload), "quota_exceeded") {
				quotaAudit = true
			}
		}
		if quotaAudit {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	a.Check("egress quota denial is audited", quotaAudit, "audited=%v", quotaAudit)
	_ = q.DeleteSandbox(ctx, sbEgress.ID)
	restoreQ()
	cleanupQuota()
	time.Sleep(300 * time.Millisecond)

	// --- exec_per_min quota (5/min) on dedicated tenant t4 ---
	eq := a.execQuota
	cleanupExec := func() {
		list, lerr := eq.ListSandboxes(ctx)
		if lerr != nil {
			return
		}
		for _, sb := range list {
			if sb.State == "ready" || sb.State == "running" || sb.State == "creating" || sb.State == "stopping" {
				_ = eq.DeleteSandbox(ctx, sb.ID)
			}
		}
	}
	cleanupExec()
	sbExec, err := a.createSandboxWith(ctx, eq, client.CreateSandboxOptions{TTLSeconds: 180})
	if err != nil {
		return fmt.Errorf("exec quota baseline create: %w", err)
	}
	execOK, execRejected := 0, 0
	var lastErr string
	for i := 0; i < 7; i++ {
		res, xerr := eq.Exec(ctx, sbExec, client.ExecOptions{Cmd: []string{"echo", fmt.Sprintf("q-%d", i)}, TimeoutMS: 10000})
		if xerr == nil && res.ExitCode == 0 {
			execOK++
			continue
		}
		st, code, _ := apiErrorInfo(xerr)
		lastErr = fmt.Sprintf("status=%d code=%s err=%v", st, code, xerr)
		if st == 429 || code == "quota_exceeded" || strings.Contains(strings.ToLower(lastErr), "quota") || strings.Contains(strings.ToLower(lastErr), "rate") {
			execRejected++
		}
	}
	a.Check("exec_per_min quota rejects execs beyond 5 per minute", execOK <= 5 && execRejected >= 1 && strings.Contains(lastErr, "quota_exceeded"), "ok=%d rejected=%d last_err=%s", execOK, execRejected, truncate(lastErr, 160))
	// Denials are audited as exec_quota_exceeded.
	qAuditOK := false
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		evs, _ := eq.ListAudit(ctx, sbExec.ID, "exec_quota_exceeded")
		if len(evs) >= 1 {
			qAuditOK = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	a.Check("exec_per_min denial is audited", qAuditOK, "audited=%v", qAuditOK)
	_ = eq.DeleteSandbox(ctx, sbExec.ID)
	cleanupExec()
	return nil
}

// scenSnapshotEdges covers snapshot/fork input validation, force deletion with
// live forks, GC and snapshot lifetime after source sandbox deletion.
func scenSnapshotEdges(ctx context.Context, a *Agent) error {
	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}
	if err := a.cli.WriteFile(ctx, sb.ID, "/workspace/base.txt", []byte("snapshot-base\n"), "0644"); err != nil {
		return err
	}
	snap, err := a.cli.CreateSnapshot(ctx, sb.ID, "edge-snap")
	if err != nil {
		return err
	}
	a.trackSnapshot(snap.ID)
	snapListResp, err := a.raw(ctx, http.MethodGet, "/v1/snapshots", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	var snapList struct {
		Snapshots []map[string]any `json:"snapshots"`
	}
	_ = snapListResp.decode(&snapList)
	var fullSnap map[string]any
	for _, s := range snapList.Snapshots {
		if asString(s["id"]) == snap.ID {
			fullSnap = s
		}
	}
	a.Check("snapshot metadata is complete",
		fullSnap != nil && strings.HasPrefix(snap.ID, "snap_") && asString(fullSnap["state"]) == "active" && fullSnap["refcount"] == float64(0) &&
			len(asString(fullSnap["digest"])) == 64 && asMap(fullSnap)["size_bytes"] != nil && len(asSlice(fullSnap["layers"])) > 0 &&
			asString(fullSnap["name"]) == "edge-snap" && asString(fullSnap["template"]) == a.cfg.Template,
		"snap=%v", fullSnap)

	// fork count 0 defaults to 1.
	resp, err := a.raw(ctx, http.MethodPost, "/v1/snapshots/"+snap.ID+"/fork", a.cfg.APIKey, map[string]any{"count": 0}, nil)
	if err != nil {
		return err
	}
	var zeroForks []client.Sandbox
	_ = resp.decode(&zeroForks)
	for _, f := range zeroForks {
		a.trackSandbox(a.cli, f.ID)
	}
	a.Check("fork count 0 defaults to one sandbox", resp.Status == 201 && len(zeroForks) == 1 && zeroForks[0].State == "ready", "status=%d count=%d", resp.Status, len(zeroForks))
	for _, f := range zeroForks {
		_ = a.cli.DeleteSandbox(ctx, f.ID)
	}

	// Negative fork count should be rejected per protocol (1..10).
	resp, err = a.raw(ctx, http.MethodPost, "/v1/snapshots/"+snap.ID+"/fork", a.cfg.APIKey, map[string]any{"count": -2}, nil)
	if err != nil {
		return err
	}
	if resp.Status == 201 {
		var negForks []client.Sandbox
		_ = resp.decode(&negForks)
		for _, f := range negForks {
			a.trackSandbox(a.cli, f.ID)
			_ = a.cli.DeleteSandbox(ctx, f.ID)
		}
	}
	a.Check("negative fork count is rejected with 400 invalid_fork_count", resp.Status == 400 && resp.code() == "invalid_fork_count", "status=%d code=%s body=%s", resp.Status, resp.code(), truncate(resp.text(), 120))

	resp, err = a.raw(ctx, http.MethodPost, "/v1/snapshots/"+snap.ID+"/fork", a.cfg.APIKey, map[string]any{"count": "two"}, nil)
	if err != nil {
		return err
	}
	a.Check("non-integer fork count is 400 invalid_json", resp.Status == 400 && resp.code() == "invalid_json", "status=%d code=%s", resp.Status, resp.code())

	// Snapshot of a stopped sandbox is rejected.
	stopped, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}
	if err := a.cli.DeleteSandbox(ctx, stopped.ID); err != nil {
		return err
	}
	resp, err = a.raw(ctx, http.MethodPost, "/v1/sandboxes/"+stopped.ID+"/snapshot", a.cfg.APIKey, map[string]any{"name": "stopped-snap"}, nil)
	if err != nil {
		return err
	}
	a.Check("snapshot of stopped sandbox is 409 sandbox_not_active", resp.Status == 409 && resp.code() == "sandbox_not_active", "status=%d code=%s", resp.Status, resp.code())

	// Snapshot survives deletion of its source sandbox.
	if err := a.cli.DeleteSandbox(ctx, sb.ID); err != nil {
		return err
	}
	forks, err := a.cli.ForkSnapshot(ctx, snap.ID, 1)
	if err != nil {
		return fmt.Errorf("fork after source sandbox deletion: %w", err)
	}
	for _, f := range forks {
		a.trackSandbox(a.cli, f.ID)
	}
	inherited := false
	if len(forks) == 1 {
		data, rerr := a.cli.ReadFile(ctx, forks[0].ID, "/workspace/base.txt")
		inherited = rerr == nil && string(data) == "snapshot-base\n"
	}
	a.Check("fork after source sandbox deletion works and inherits files", len(forks) == 1 && inherited, "forks=%d inherited=%v", len(forks), inherited)

	// Snapshot in use cannot be deleted without force; force delete defers
	// purge until the last fork is gone.
	resp, err = a.raw(ctx, http.MethodDelete, "/v1/snapshots/"+snap.ID, a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("delete snapshot with live fork is 409 snapshot_in_use", resp.Status == 409 && resp.code() == "snapshot_in_use", "status=%d code=%s", resp.Status, resp.code())
	resp, err = a.raw(ctx, http.MethodDelete, "/v1/snapshots/"+snap.ID+"?force=true", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	var forced map[string]any
	_ = resp.decode(&forced)
	a.Check("force delete snapshot with live fork is accepted as deleting", resp.Status == 200 && asString(forced["state"]) == "deleting", "status=%d state=%s body=%s", resp.Status, asString(forced["state"]), truncate(resp.text(), 140))

	for _, f := range forks {
		_ = a.cli.DeleteSandbox(ctx, f.ID)
	}
	deadline := time.Now().Add(20 * time.Second)
	deleted := false
	for time.Now().Before(deadline) {
		r, rerr := a.raw(ctx, http.MethodGet, "/v1/snapshots?include_deleted=1", a.cfg.APIKey, nil, nil)
		if rerr == nil && r.Status == 200 {
			var out struct {
				Snapshots []client.Snapshot `json:"snapshots"`
			}
			_ = r.decode(&out)
			for _, s := range out.Snapshots {
				if s.ID == snap.ID && s.State == "deleted" {
					deleted = true
				}
			}
		}
		if deleted {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	a.Check("force-deleted snapshot is purged after last fork is removed", deleted, "deleted=%v", deleted)

	// List filters: default excludes deleted, state=deleted includes only deleted.
	resp, err = a.raw(ctx, http.MethodGet, "/v1/snapshots", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("default snapshot list excludes deleted snapshots", resp.Status == 200 && !strings.Contains(resp.text(), snap.ID), "status=%d contains=%v", resp.Status, strings.Contains(resp.text(), snap.ID))
	resp, err = a.raw(ctx, http.MethodGet, "/v1/snapshots?state=deleted", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	var delList struct {
		Snapshots []client.Snapshot `json:"snapshots"`
	}
	_ = resp.decode(&delList)
	onlyDeleted := resp.Status == 200 && len(delList.Snapshots) > 0
	foundSnap := false
	for _, s := range delList.Snapshots {
		if s.State != "deleted" {
			onlyDeleted = false
		}
		if s.ID == snap.ID {
			foundSnap = true
		}
	}
	a.Check("state=deleted returns only deleted snapshots including ours", onlyDeleted && foundSnap, "status=%d count=%d found=%v only_deleted=%v", resp.Status, len(delList.Snapshots), foundSnap, onlyDeleted)
	return nil
}

// scenMCPErrorPaths exercises the MCP server error contract and the approval
// flow driven through MCP tools.
func scenMCPErrorPaths(ctx context.Context, a *Agent) error {
	mc, err := startMCP(ctx, a.cfg.MCPBin, a.cfg.BaseURL, a.cfg.APIKey)
	if err != nil {
		return err
	}
	defer mc.close()
	if _, err := mc.request("initialize", map[string]any{
		"protocolVersion": "2024-11-05", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "airlock-e2e-agent", "version": "0.1.0"},
	}, 15*time.Second); err != nil {
		return fmt.Errorf("mcp initialize: %w", err)
	}
	_ = mc.notify("notifications/initialized", nil)

	_, err = mc.request("does/not/exist", map[string]any{}, 5*time.Second)
	a.Check("MCP unknown method returns JSON-RPC error", err != nil, "err=%v", err)

	_, isErr, text, err := mc.callTool("sandbox_delete_everything", map[string]any{}, 10*time.Second)
	a.Check("MCP unknown tool returns an error", err != nil || isErr, "err=%v isError=%v text=%s", err, isErr, truncate(text, 120))

	callErr := func(name, check, tool string, args map[string]any, wantSubstr string) {
		_, isErr, text, err := mc.callTool(tool, args, 20*time.Second)
		a.Check(name, err == nil && isErr && strings.Contains(text, wantSubstr), "err=%v isError=%v text=%s", err, isErr, truncate(text, 180))
	}
	callErr("MCP sandbox_create requires template", "", "sandbox_create", map[string]any{}, "template is required")
	callErr("MCP sandbox_create rejects unknown template", "", "sandbox_create", map[string]any{"template": "nope"}, "template_not_found")
	callErr("MCP sandbox_exec requires sandbox_id", "", "sandbox_exec", map[string]any{"sandbox_id": "", "cmd": []any{"echo", "x"}}, "sandbox_id and cmd are required")
	callErr("MCP sandbox_exec requires cmd", "", "sandbox_exec", map[string]any{"sandbox_id": "sb_x"}, "cmd is required")
	callErr("MCP sandbox_exec rejects non-array cmd", "", "sandbox_exec", map[string]any{"sandbox_id": "sb_x", "cmd": 123}, "cmd must be")
	callErr("MCP sandbox_exec rejects empty cmd", "", "sandbox_exec", map[string]any{"sandbox_id": "sb_x", "cmd": []any{}}, "cmd must not be empty")
	callErr("MCP sandbox_exec unknown sandbox is sandbox_not_found", "", "sandbox_exec", map[string]any{"sandbox_id": "sb_missing", "cmd": []any{"echo", "x"}}, "sandbox_not_found")
	callErr("MCP sandbox_read_file unknown sandbox is sandbox_not_found", "", "sandbox_read_file", map[string]any{"sandbox_id": "sb_missing", "path": "/etc/passwd"}, "sandbox_not_found")
	callErr("MCP sandbox_write_file requires path", "", "sandbox_write_file", map[string]any{"sandbox_id": "sb_x", "content": "x"}, "sandbox_id and path are required")
	callErr("MCP sandbox_write_file rejects invalid base64", "", "sandbox_write_file", map[string]any{"sandbox_id": "sb_x", "path": "/workspace/x", "content": "@@@", "encoding": "base64"}, "invalid base64")
	callErr("MCP sandbox_list_files unknown sandbox is sandbox_not_found", "", "sandbox_list_files", map[string]any{"sandbox_id": "sb_missing"}, "sandbox_not_found")
	callErr("MCP sandbox_snapshot unknown sandbox is sandbox_not_found", "", "sandbox_snapshot", map[string]any{"sandbox_id": "sb_missing"}, "sandbox_not_found")
	callErr("MCP sandbox_fork unknown snapshot is snapshot_not_found", "", "sandbox_fork", map[string]any{"snapshot_id": "snap_missing", "count": 1}, "snapshot_not_found")
	callErr("MCP sandbox_fork rejects count above 10", "", "sandbox_fork", map[string]any{"snapshot_id": "snap_missing", "count": 11}, "invalid_fork_count")
	callErr("MCP sandbox_destroy unknown sandbox is sandbox_not_found", "", "sandbox_destroy", map[string]any{"sandbox_id": "sb_missing"}, "sandbox_not_found")

	created, isErr, text, err := mc.callTool("sandbox_create", map[string]any{"template": a.cfg.Template, "ttl_seconds": 180}, 60*time.Second)
	if err != nil || isErr {
		return fmt.Errorf("mcp sandbox_create failed: err=%v isErr=%v text=%s", err, isErr, truncate(text, 200))
	}
	id := asString(created["id"])
	a.trackSandbox(a.cli, id)

	// String cmd convenience + guardrail hard deny.
	res, isErr, text, err := mc.callTool("sandbox_exec", map[string]any{"sandbox_id": id, "cmd": "echo mcp-string-ok"}, 30*time.Second)
	a.Check("MCP sandbox_exec accepts a shell string cmd", err == nil && !isErr && asString(res["stdout"]) != "" && strings.Contains(asString(res["stdout"]), "mcp-string-ok"), "err=%v isErr=%v text=%s", err, isErr, truncate(text, 160))
	_, isErr, text, err = mc.callTool("sandbox_exec", map[string]any{"sandbox_id": id, "cmd": []any{"sh", "-c", "rm -rf /"}}, 30*time.Second)
	a.Check("MCP sandbox_exec enforces hard-deny guardrail", err == nil && isErr && strings.Contains(text, "guardrail_denied"), "err=%v isErr=%v text=%s", err, isErr, truncate(text, 160))

	// Binary file roundtrip through base64 encoding.
	_, isErr, text, err = mc.callTool("sandbox_write_file", map[string]any{
		"sandbox_id": id, "path": "/workspace/bin.dat", "content": "AAEC/4lQTkc=", "encoding": "base64", "mode": "0600",
	}, 30*time.Second)
	a.Check("MCP sandbox_write_file accepts base64 content", err == nil && !isErr, "err=%v isErr=%v text=%s", err, isErr, truncate(text, 160))
	read, isErr, text, err := mc.callTool("sandbox_read_file", map[string]any{"sandbox_id": id, "path": "/workspace/bin.dat", "encoding": "base64"}, 30*time.Second)
	a.Check("MCP sandbox_read_file returns exact base64 bytes", err == nil && !isErr && asString(read["content"]) == "AAEC/4lQTkc=", "err=%v isErr=%v text=%s", err, isErr, truncate(text, 160))

	// Approval flow through MCP: require -> approve via API -> retry succeeds.
	apCmd := []any{"pip", "install", "--no-index", "--find-links", "/opt/wheels", "--target", "/workspace/mcp-site", "airlock-demo"}
	_, isErr, text, err = mc.callTool("sandbox_exec", map[string]any{"sandbox_id": id, "cmd": apCmd, "timeout_ms": 30000}, 30*time.Second)
	var apInfo map[string]any
	_ = json.Unmarshal([]byte(text), &apInfo)
	apID := asString(apInfo["approval_id"])
	a.Check("MCP sandbox_exec returns approval_required with approval_id", err == nil && isErr && strings.Contains(text, "approval_required") && apID != "", "err=%v isErr=%v text=%s", err, isErr, truncate(text, 200))
	if apID != "" {
		a.onCleanup(func(ctx context.Context) { _, _ = a.approver.DecideApproval(ctx, apID, false, "e2e cleanup") })
		if _, derr := a.approver.DecideApproval(ctx, apID, true, "mcp approved"); derr != nil {
			return derr
		}
		res, isErr, text, err = mc.callTool("sandbox_exec", map[string]any{"sandbox_id": id, "cmd": apCmd, "timeout_ms": 120000}, 120*time.Second)
		a.Check("MCP sandbox_exec retry after approval succeeds", err == nil && !isErr && res["exit_code"] == float64(0), "err=%v isErr=%v text=%s", err, isErr, truncate(text, 200))
		_, isErr, text, err = mc.callTool("sandbox_exec", map[string]any{"sandbox_id": id, "cmd": apCmd, "timeout_ms": 30000}, 30*time.Second)
		var ap2 map[string]any
		_ = json.Unmarshal([]byte(text), &ap2)
		a.Check("MCP approved command is single-use", err == nil && isErr && asString(ap2["approval_id"]) != "" && asString(ap2["approval_id"]) != apID, "err=%v isErr=%v text=%s", err, isErr, truncate(text, 200))
		if id2 := asString(ap2["approval_id"]); id2 != "" {
			_, _ = a.approver.DecideApproval(ctx, id2, false, "e2e cleanup")
		}
	}

	// MCP with a bogus API key reports unauthorized errors without crashing.
	bad, err := startMCP(ctx, a.cfg.MCPBin, a.cfg.BaseURL, "ak_bogus_key")
	if err != nil {
		return err
	}
	defer bad.close()
	if _, err := bad.request("initialize", map[string]any{
		"protocolVersion": "2024-11-05", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "airlock-e2e-agent", "version": "0.1.0"},
	}, 15*time.Second); err != nil {
		return fmt.Errorf("bad-key mcp initialize: %w", err)
	}
	_ = bad.notify("notifications/initialized", nil)
	_, isErr, text, err = bad.callTool("sandbox_create", map[string]any{"template": a.cfg.Template}, 15*time.Second)
	a.Check("MCP with invalid API key returns unauthorized tool error", err == nil && isErr && strings.Contains(text, "unauthorized"), "err=%v isErr=%v text=%s", err, isErr, truncate(text, 180))
	_, err = bad.request("tools/list", nil, 10*time.Second)
	a.Check("MCP with invalid API key still serves tools/list", err == nil, "err=%v", err)
	return nil
}

type latencyStats struct {
	Count int     `json:"count"`
	P50   float64 `json:"p50_ms"`
	P95   float64 `json:"p95_ms"`
	P99   float64 `json:"p99_ms"`
	Max   float64 `json:"max_ms"`
	Mean  float64 `json:"mean_ms"`
}

func computeLatency(d []time.Duration) latencyStats {
	if len(d) == 0 {
		return latencyStats{}
	}
	vals := make([]float64, len(d))
	sum := 0.0
	for i, x := range d {
		vals[i] = float64(x.Microseconds()) / 1000.0
		sum += vals[i]
	}
	sort.Float64s(vals)
	at := func(p float64) float64 {
		idx := int(float64(len(vals)-1) * p)
		if idx < 0 {
			idx = 0
		}
		if idx >= len(vals) {
			idx = len(vals) - 1
		}
		return vals[idx]
	}
	return latencyStats{
		Count: len(vals),
		P50:   at(0.50),
		P95:   at(0.95),
		P99:   at(0.99),
		Max:   vals[len(vals)-1],
		Mean:  sum / float64(len(vals)),
	}
}

// scenLoadLatency runs a bounded concurrent workload and reports latency
// percentiles for create, exec, API read and delete.
func scenLoadLatency(ctx context.Context, a *Agent) error {
	// Warm up the worker pool once.
	warm, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 120})
	if err != nil {
		return err
	}
	if _, xerr := a.cli.Exec(ctx, warm, client.ExecOptions{Cmd: []string{"echo", "warm"}, TimeoutMS: 15000}); xerr != nil {
		return fmt.Errorf("warmup exec: %w", xerr)
	}
	_ = a.cli.DeleteSandbox(ctx, warm.ID)

	const nSandboxes = 10
	const execsPerSandbox = 3
	createLat := make([]time.Duration, nSandboxes)
	sandboxes := make([]client.Sandbox, nSandboxes)
	createErrs := make([]error, nSandboxes)
	var wg sync.WaitGroup
	for i := 0; i < nSandboxes; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{Template: a.cfg.Template, TTLSeconds: 180})
			createLat[i] = time.Since(start)
			createErrs[i] = err
			sandboxes[i] = sb
		}()
	}
	wg.Wait()
	created := 0
	var createFailures []string
	for i, err := range createErrs {
		if err == nil && sandboxes[i].ID != "" {
			created++
		} else {
			createFailures = append(createFailures, fmt.Sprintf("%d:%v", i, err))
		}
	}
	createStats := computeLatency(createLat)
	a.Check("load: 10 concurrent sandbox creates succeed", created == nSandboxes, "created=%d/%d failures=%v", created, nSandboxes, createFailures)

	// Concurrent execs across all sandboxes.
	totalExecs := nSandboxes * execsPerSandbox
	execLat := make([]time.Duration, totalExecs)
	execErrs := make([]error, totalExecs)
	for i := 0; i < nSandboxes; i++ {
		if sandboxes[i].ID == "" {
			continue
		}
		for j := 0; j < execsPerSandbox; j++ {
			idx := i*execsPerSandbox + j
			i, j, idx := i, j, idx
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now()
				res, xerr := a.cli.Exec(ctx, sandboxes[i], client.ExecOptions{
					Cmd: []string{"python3", "-c", fmt.Sprintf("print('load-%d-%d')", i, j)}, TimeoutMS: 60000,
				})
				execLat[idx] = time.Since(start)
				if xerr != nil {
					execErrs[idx] = xerr
					return
				}
				want := fmt.Sprintf("load-%d-%d", i, j)
				if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != want {
					execErrs[idx] = fmt.Errorf("exit=%d stdout=%q want=%q", res.ExitCode, truncate(res.Stdout, 60), want)
				}
			}()
		}
	}
	wg.Wait()
	execOK := 0
	var execFailures []string
	for i, err := range execErrs {
		if err == nil {
			execOK++
		} else {
			execFailures = append(execFailures, fmt.Sprintf("%d:%v", i, err))
		}
	}
	execStats := computeLatency(execLat)
	a.Check("load: all concurrent execs succeed with isolated output", execOK == totalExecs, "ok=%d/%d failures=%v", execOK, totalExecs, execFailures)

	// Sequential API read latency.
	const apiReads = 100
	apiLat := make([]time.Duration, apiReads)
	apiErrs := 0
	for i := 0; i < apiReads; i++ {
		start := time.Now()
		resp, rerr := a.raw(ctx, http.MethodGet, "/v1/sandboxes?limit=5", a.cfg.APIKey, nil, nil)
		apiLat[i] = time.Since(start)
		if rerr != nil || resp.Status != 200 {
			apiErrs++
		}
	}
	apiStats := computeLatency(apiLat)
	a.Check("load: 100 sequential list requests succeed", apiErrs == 0, "errors=%d/%d", apiErrs, apiReads)

	// Concurrent deletes.
	delLat := make([]time.Duration, nSandboxes)
	delErrs := make([]error, nSandboxes)
	for i := 0; i < nSandboxes; i++ {
		if sandboxes[i].ID == "" {
			continue
		}
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			delErrs[i] = a.cli.DeleteSandbox(ctx, sandboxes[i].ID)
			delLat[i] = time.Since(start)
		}()
	}
	wg.Wait()
	delOK := 0
	for i, err := range delErrs {
		if err == nil && sandboxes[i].ID != "" {
			delOK++
		}
	}
	delStats := computeLatency(delLat)
	a.Check("load: 10 concurrent deletes succeed", delOK == nSandboxes, "ok=%d/%d", delOK, nSandboxes)

	// Audit correctness: each sandbox should have exactly 3 exec_completed events.
	auditBad := 0
	for _, sb := range sandboxes {
		if sb.ID == "" {
			continue
		}
		evs, aerr := a.cli.ListAudit(ctx, sb.ID, "exec_completed")
		if aerr != nil || len(evs) != execsPerSandbox {
			auditBad++
		}
	}
	a.Check("load: audit records exactly 3 exec_completed per sandbox", auditBad == 0, "mismatched_sandboxes=%d", auditBad)

	// No active leftovers.
	list, lerr := a.cli.ListSandboxes(ctx)
	leaked := 0
	for _, sb := range list {
		if sb.State == "ready" || sb.State == "creating" || sb.State == "stopping" {
			leaked++
		}
	}
	a.Check("load: no active sandbox leaked after workload", lerr == nil && leaked == 0, "err=%v leaked=%d", lerr, leaked)

	a.Note("latency", map[string]any{
		"create":   createStats,
		"exec":     execStats,
		"delete":   delStats,
		"api_list": apiStats,
	})
	a.Check("load: create p95 under 30s", createStats.P95 < 30000, "p50=%.1fms p95=%.1fms max=%.1fms", createStats.P50, createStats.P95, createStats.Max)
	a.Check("load: exec p95 under 10s", execStats.P95 < 10000, "p50=%.1fms p95=%.1fms max=%.1fms", execStats.P50, execStats.P95, execStats.Max)
	a.Check("load: API list p95 under 1s", apiStats.P95 < 1000, "p50=%.1fms p95=%.1fms max=%.1fms", apiStats.P50, apiStats.P95, apiStats.Max)
	return nil
}

func parsePromMetrics(body string) map[string]float64 {
	out := map[string]float64{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.LastIndex(line, " ")
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		v, err := strconv.ParseFloat(strings.TrimSpace(line[idx+1:]), 64)
		if err != nil {
			continue
		}
		out[name] = v
	}
	return out
}

func sumMetricPrefix(m map[string]float64, prefix string) float64 {
	total := 0.0
	for k, v := range m {
		if strings.HasPrefix(k, prefix) {
			total += v
		}
	}
	return total
}

func metricValue(m map[string]float64, key string) float64 { return m[key] }

// scenAuditMetricsCorrectness checks metric counter deltas for controlled
// operations and audit/decision payload and filter correctness.
func scenAuditMetricsCorrectness(ctx context.Context, a *Agent) error {
	scrape := func() (map[string]float64, string, error) {
		resp, err := a.raw(ctx, http.MethodGet, "/metrics", a.cfg.APIKey, nil, nil)
		if err != nil {
			return nil, "", err
		}
		if resp.Status != 200 {
			return nil, "", fmt.Errorf("metrics status=%d", resp.Status)
		}
		body := string(resp.Body)
		return parsePromMetrics(body), body, nil
	}
	before, _, err := scrape()
	if err != nil {
		return err
	}

	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 180})
	if err != nil {
		return err
	}
	if _, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"echo", "metric-one"}, TimeoutMS: 15000}); xerr != nil {
		return fmt.Errorf("exec 1: %w", xerr)
	}
	if _, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"echo", "metric-two"}, TimeoutMS: 15000}); xerr != nil {
		return fmt.Errorf("exec 2: %w", xerr)
	}
	_, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"sh", "-c", "rm -rf /"}, TimeoutMS: 10000})
	_, denyCode, _ := apiErrorInfo(xerr)
	a.Check("controlled guardrail deny recorded", denyCode == "guardrail_denied", "code=%s", denyCode)

	apID, err := triggerPipApproval(ctx, a, sb, "/workspace/metric-site")
	if err != nil {
		return err
	}
	if _, derr := a.approver.DecideApproval(ctx, apID, false, "metrics-deny"); derr != nil {
		return derr
	}
	snap, err := a.cli.CreateSnapshot(ctx, sb.ID, "metrics-snap")
	if err != nil {
		return fmt.Errorf("metrics snapshot: %w", err)
	}
	a.trackSnapshot(snap.ID)
	if err := a.cli.DeleteSnapshot(ctx, snap.ID, true); err != nil {
		return fmt.Errorf("metrics snapshot delete: %w", err)
	}
	if err := a.cli.DeleteSandbox(ctx, sb.ID); err != nil {
		return err
	}

	// Poll briefly so async counters (snapshot delete) settle.
	deadline := time.Now().Add(10 * time.Second)
	var after map[string]float64
	body := ""
	okAll := false
	for {
		after, body, err = scrape()
		if err != nil {
			return err
		}
		execDelta := sumMetricPrefix(after, `airlock_exec_total{reason="exited"`) - sumMetricPrefix(before, `airlock_exec_total{reason="exited"`)
		denyDelta := sumMetricPrefix(after, `airlock_guardrail_decisions_total{decision="deny"`) - sumMetricPrefix(before, `airlock_guardrail_decisions_total{decision="deny"`)
		reqDelta := sumMetricPrefix(after, `airlock_guardrail_decisions_total{decision="require_approval"`) - sumMetricPrefix(before, `airlock_guardrail_decisions_total{decision="require_approval"`)
		snapCreateDelta := metricValue(after, `airlock_snapshot_operations_total{op="create",result="success"}`) - metricValue(before, `airlock_snapshot_operations_total{op="create",result="success"}`)
		snapDelDelta := metricValue(after, `airlock_snapshot_operations_total{op="delete",result="success"}`) - metricValue(before, `airlock_snapshot_operations_total{op="delete",result="success"}`)
		if execDelta >= 2 && denyDelta >= 1 && reqDelta >= 1 && snapCreateDelta >= 1 && snapDelDelta >= 1 {
			okAll = true
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	a.Check("metrics counters advance for exec, deny, require_approval, snapshot create/delete",
		okAll, "exec=%.0f deny=%.0f require=%.0f snap_create=%.0f snap_delete=%.0f",
		sumMetricPrefix(after, `airlock_exec_total{reason="exited"`)-sumMetricPrefix(before, `airlock_exec_total{reason="exited"`),
		sumMetricPrefix(after, `airlock_guardrail_decisions_total{decision="deny"`)-sumMetricPrefix(before, `airlock_guardrail_decisions_total{decision="deny"`),
		sumMetricPrefix(after, `airlock_guardrail_decisions_total{decision="require_approval"`)-sumMetricPrefix(before, `airlock_guardrail_decisions_total{decision="require_approval"`),
		metricValue(after, `airlock_snapshot_operations_total{op="create",result="success"}`)-metricValue(before, `airlock_snapshot_operations_total{op="create",result="success"}`),
		metricValue(after, `airlock_snapshot_operations_total{op="delete",result="success"}`)-metricValue(before, `airlock_snapshot_operations_total{op="delete",result="success"}`))

	snapBytesDelta := metricValue(after, `airlock_snapshot_bytes_total{op="create"}`) - metricValue(before, `airlock_snapshot_bytes_total{op="create"}`)
	createDelta := metricValue(after, `airlock_sandbox_create_total{result="success",template="python"}`) - metricValue(before, `airlock_sandbox_create_total{result="success",template="python"}`)
	if createDelta < 1 {
		// Label order may differ in the registry; fall back to prefix sum.
		createDelta = sumMetricPrefix(after, `airlock_sandbox_create_total{`) - sumMetricPrefix(before, `airlock_sandbox_create_total{`)
	}
	a.Check("metrics snapshot bytes counter advances", snapBytesDelta >= 1000, "delta=%.0f", snapBytesDelta)
	a.Check("metrics sandbox create counter advances", createDelta >= 1, "delta=%.0f", createDelta)

	// Low-cardinality / hygiene checks on the scrape body.
	badLabels := strings.Contains(body, "tenant=") || strings.Contains(body, "sb_") || strings.Contains(body, "apr_") || strings.Contains(body, "snap_")
	a.Check("metrics avoid high-cardinality tenant/sandbox/approval/snapshot labels", !badLabels, "has_bad_label=%v", badLabels)
	a.Check("metrics contain no NaN values", !strings.Contains(body, "NaN"), "has_nan=%v", strings.Contains(body, "NaN"))

	// --- audit payload correctness ---
	requested, err := a.cli.ListAudit(ctx, sb.ID, "sandbox_requested")
	if err != nil {
		return err
	}
	createdEvs, _ := a.cli.ListAudit(ctx, sb.ID, "sandbox_created")
	createdPayloadOK := false
	for _, ev := range createdEvs {
		var p map[string]any
		if json.Unmarshal(ev.Payload, &p) == nil && asString(p["template"]) == a.cfg.Template && asString(p["worker_id"]) != "" {
			if _, ok := p["warm"]; ok {
				createdPayloadOK = true
			}
		}
	}
	a.Check("audit sandbox_requested/sandbox_created carry template and worker_id", len(requested) >= 1 && len(createdEvs) >= 1 && createdPayloadOK, "requested=%d created=%d payload_ok=%v", len(requested), len(createdEvs), createdPayloadOK)

	execEvs, _ := a.cli.ListAudit(ctx, sb.ID, "exec_completed")
	execPayloadOK := len(execEvs) == 2
	for _, ev := range execEvs {
		var p map[string]any
		if json.Unmarshal(ev.Payload, &p) != nil || asString(p["reason"]) != "exited" || p["exit_code"] != float64(0) || asString(p["exec_id"]) == "" || asString(p["decision_id"]) == "" {
			execPayloadOK = false
		}
	}
	a.Check("audit exec_completed has exec_id/decision_id/reason/exit_code for both execs", execPayloadOK, "events=%d", len(execEvs))

	grEvs, _ := a.cli.ListAudit(ctx, sb.ID, "guardrail_decision")
	var sawDeny, sawApprovalReq, sawAllow bool
	for _, ev := range grEvs {
		var p map[string]any
		if json.Unmarshal(ev.Payload, &p) != nil {
			continue
		}
		switch asString(p["decision"]) {
		case "deny":
			if asString(p["source"]) == "static" && strings.Contains(asString(p["reason"]), "hard_deny") {
				sawDeny = true
			}
		case "require_approval":
			if asString(p["approval_id"]) != "" {
				sawApprovalReq = true
			}
		case "allow":
			sawAllow = true
		}
	}
	a.Check("audit guardrail_decision records allow, deny(hard_deny) and require_approval", sawAllow && sawDeny && sawApprovalReq, "allow=%v deny=%v require=%v events=%d", sawAllow, sawDeny, sawApprovalReq, len(grEvs))

	apEvs, _ := a.cli.ListAudit(ctx, sb.ID, "approval_decided")
	apPayloadOK := false
	for _, ev := range apEvs {
		var p map[string]any
		if json.Unmarshal(ev.Payload, &p) == nil && asString(p["approval_id"]) == apID && asString(p["status"]) == "denied" && asString(p["note"]) == "metrics-deny" && asString(p["cmd_hash"]) != "" {
			apPayloadOK = true
		}
	}
	a.Check("audit approval_decided carries approval_id/status/note/cmd_hash", apPayloadOK, "events=%d", len(apEvs))

	snapEvs, _ := a.cli.ListAudit(ctx, sb.ID, "snapshot_created")
	snapPayloadOK := false
	for _, ev := range snapEvs {
		var p map[string]any
		if json.Unmarshal(ev.Payload, &p) == nil && asString(p["snapshot_id"]) == snap.ID && len(asString(p["digest"])) == 64 && asMap(p)["size_bytes"] != nil {
			snapPayloadOK = true
		}
	}
	a.Check("audit snapshot_created carries snapshot_id/digest/size_bytes", snapPayloadOK, "events=%d", len(snapEvs))

	// Audit filters and pagination.
	resp, err := a.raw(ctx, http.MethodGet, "/v1/audit?sandbox_id="+sb.ID+"&kind=exec_completed&limit=1", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	var page struct {
		Events []client.AuditEvent `json:"events"`
		Next   int64               `json:"next_since_id"`
	}
	_ = resp.decode(&page)
	a.Check("audit sandbox_id+kind+limit filter returns one event with matching next_since_id", resp.Status == 200 && len(page.Events) == 1 && page.Next == page.Events[0].ID, "status=%d events=%d next=%d", resp.Status, len(page.Events), page.Next)
	resp, err = a.raw(ctx, http.MethodGet, "/v1/audit?sandbox_id="+sb.ID+"&kind=exec_completed&limit=2", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	_ = resp.decode(&page)
	a.Check("audit limit=2 returns two events in ascending id order", resp.Status == 200 && len(page.Events) == 2 && page.Events[0].ID < page.Events[1].ID, "status=%d events=%d", resp.Status, len(page.Events))

	// Decisions endpoint payload.
	resp, err = a.raw(ctx, http.MethodGet, "/v1/decisions?sandbox_id="+sb.ID+"&limit=100", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	var decResp struct {
		Decisions []map[string]any `json:"decisions"`
	}
	_ = resp.decode(&decResp)
	sawPolicyAllow, sawDenyDecision, sawApprovalDecision := false, false, false
	for _, d := range decResp.Decisions {
		switch asString(d["decision"]) {
		case "allow":
			if asString(d["source"]) == "policy" {
				sawPolicyAllow = true
			}
		case "deny":
			if asString(d["reason"]) != "" {
				sawDenyDecision = true
			}
		case "require_approval":
			sawApprovalDecision = true
		}
	}
	a.Check("decisions endpoint exposes policy allow, deny and require_approval records", resp.Status == 200 && sawPolicyAllow && sawDenyDecision && sawApprovalDecision, "status=%d decisions=%d allow=%v deny=%v require=%v", resp.Status, len(decResp.Decisions), sawPolicyAllow, sawDenyDecision, sawApprovalDecision)
	resp, err = a.raw(ctx, http.MethodGet, "/v1/decisions?sandbox_id="+sb.ID+"&limit=1", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	_ = resp.decode(&decResp)
	a.Check("decisions limit=1 returns at most one record", resp.Status == 200 && len(decResp.Decisions) == 1, "status=%d count=%d", resp.Status, len(decResp.Decisions))

	// Audit tenant isolation for this sandbox.
	for _, ev := range execEvs {
		if ev.TenantID != "" && ev.TenantID != "t1" {
			a.Check("audit events for t1 sandbox carry tenant_id t1", false, "tenant_id=%s", ev.TenantID)
			break
		}
	}
	if a.other != nil {
		resp, err := a.raw(ctx, http.MethodGet, "/v1/audit?sandbox_id="+sb.ID+"&limit=100", a.cfg.OtherKey, nil, nil)
		if err != nil {
			return err
		}
		a.Check("t2 cannot see t1 sandbox audit events", resp.Status == 200 && strings.Contains(resp.text(), `"events":[]`), "status=%d body=%s", resp.Status, truncate(resp.text(), 140))
		resp, err = a.raw(ctx, http.MethodGet, "/v1/decisions?sandbox_id="+sb.ID+"&limit=100", a.cfg.OtherKey, nil, nil)
		if err != nil {
			return err
		}
		a.Check("t2 cannot see t1 sandbox decisions", resp.Status == 200 && strings.Contains(resp.text(), `"decisions":[]`), "status=%d body=%s", resp.Status, truncate(resp.text(), 140))
	}
	return nil
}

// scenFinalHygiene verifies that the suite left no active resources and that
// temporary policy changes were rolled back.
func scenFinalHygiene(ctx context.Context, a *Agent) error {
	checkTenant := func(name string, c *client.Client) {
		if c == nil {
			return
		}
		list, err := c.ListSandboxes(ctx)
		if err != nil {
			a.Check(name+" sandbox list readable", false, "err=%v", err)
			return
		}
		var leaked []string
		for _, sb := range list {
			switch sb.State {
			case "ready", "creating", "stopping":
				leaked = append(leaked, sb.ID)
			}
		}
		a.Check(name+" has no active sandbox leaked by the suite", len(leaked) == 0, "leaked=%v", leaked)
	}
	checkTenant("t1", a.cli)
	checkTenant("t2", a.other)
	checkTenant("t3", a.quota)
	checkTenant("t4", a.execQuota)

	_, doc, digest, err := a.policyDoc(ctx, a.cfg.APIKey)
	if err != nil {
		return err
	}
	egress := asMap(doc["egress"])
	hosts := fmt.Sprint(egress["allow_hosts"])
	tempRules := 0
	for _, r := range asSlice(doc["rules"]) {
		if strings.HasPrefix(asString(asMap(r)["id"]), "e2e-") {
			tempRules++
		}
	}
	a.Check("t1 policy restored: default deny, original allowlist, no temp rules",
		asString(egress["default"]) == "deny" && strings.Contains(hosts, "pypi.org") && !strings.Contains(hosts, "1.1.1.1") && tempRules == 0,
		"egress_default=%s hosts=%s temp_rules=%d", asString(egress["default"]), truncate(hosts, 120), tempRules)
	distinct, _ := mget(doc, "defaults", "require_distinct_approver").(bool)
	a.Check("t1 policy require_distinct_approver restored to false", !distinct, "require_distinct_approver=%v", distinct)
	a.Check("t1 policy digest is a valid sha256", len(digest) == 64, "digest_len=%d", len(digest))

	if a.quota != nil {
		_, qdoc, _, qerr := a.policyDoc(ctx, a.cfg.QuotaKey)
		qeg := asMap(qdoc["egress"])
		qhosts := fmt.Sprint(qeg["allow_hosts"])
		a.Check("t3 policy restored to default deny without test allowlist", qerr == nil && asString(qeg["default"]) == "deny" && !strings.Contains(qhosts, "1.1.1.1"), "err=%v egress=%v", qerr, qeg)
	}

	// No active test-named snapshots remain.
	for _, key := range []string{a.cfg.APIKey, a.cfg.QuotaKey} {
		if key == "" {
			continue
		}
		resp, err := a.raw(ctx, http.MethodGet, "/v1/snapshots", key, nil, nil)
		if err != nil {
			return err
		}
		if resp.Status != 200 {
			continue
		}
		var out struct {
			Snapshots []client.Snapshot `json:"snapshots"`
		}
		_ = resp.decode(&out)
		var leftover []string
		for _, s := range out.Snapshots {
			if s.State == "active" || s.State == "deleting" {
				leftover = append(leftover, s.ID+":"+s.Name)
			}
		}
		a.Check("no active/deleting snapshots remain for tenant key", len(leftover) == 0, "leftover=%v", leftover)
	}

	// Health and metrics still healthy.
	resp, err := a.raw(ctx, http.MethodGet, "/healthz", "", nil, nil)
	if err != nil {
		return err
	}
	a.Check("control plane healthy at end of suite", resp.Status == 200, "status=%d", resp.Status)
	mresp, err := a.raw(ctx, http.MethodGet, "/metrics", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	metrics := string(mresp.Body)
	a.Check("worker heartbeat metric present at end of suite", mresp.Status == 200 && strings.Contains(metrics, "airlock_worker_heartbeat_age_seconds"), "status=%d", mresp.Status)
	return nil
}
