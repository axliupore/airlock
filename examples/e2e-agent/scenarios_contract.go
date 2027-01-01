package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/axliupore/airlock/pkg/client"
)

// scenContractValidation exercises the documented API contract: request
// validation, stable error codes, method/content-type/body limits, pagination
// parameters, internal endpoint auth and file API boundaries.
func scenContractValidation(ctx context.Context, a *Agent) error {
	admin := a.cfg.APIKey

	// --- create validation matrix ---
	badCreates := []struct {
		name   string
		body   any
		status int
		code   string
	}{
		{"missing template", map[string]any{"ttl_seconds": 60}, 400, "invalid_request"},
		{"unknown template", map[string]any{"template": "no-such-template"}, 400, "template_not_found"},
		{"negative ttl", map[string]any{"template": a.cfg.Template, "ttl_seconds": -5}, 400, "invalid_request"},
		{"negative resources", map[string]any{"template": a.cfg.Template, "resources": map[string]any{"memory_bytes": -1}}, 400, "invalid_request"},
		{"disk below 16MiB", map[string]any{"template": a.cfg.Template, "resources": map[string]any{"disk_bytes": 1 << 20}}, 400, "invalid_request"},
		{"invalid network mode", map[string]any{"template": a.cfg.Template, "network": map[string]any{"mode": "bridge"}}, 400, "invalid_request"},
		{"invalid tier", map[string]any{"template": a.cfg.Template, "tier": "firecracker"}, 400, "invalid_tier"},
	}
	for _, tc := range badCreates {
		resp, err := a.raw(ctx, http.MethodPost, "/v1/sandboxes", admin, tc.body, nil)
		if err != nil {
			return err
		}
		a.Check("create rejects "+tc.name, resp.Status == tc.status && resp.code() == tc.code, "status=%d code=%s want=%d/%s body=%s", resp.Status, resp.code(), tc.status, tc.code, truncate(resp.text(), 140))
	}

	bigBody := append([]byte(`{"template":"`+a.cfg.Template+`","env":{"PAD":"`), bytes.Repeat([]byte("A"), (1<<20)+16)...)
	bigBody = append(bigBody, []byte(`"}}`)...)
	resp, err := a.raw(ctx, http.MethodPost, "/v1/sandboxes", admin, bigBody, map[string]string{"Content-Type": "application/json"})
	if err != nil {
		return err
	}
	a.Check("create body over 1MiB rejected with 413 request_too_large", resp.Status == 413 && resp.code() == "request_too_large", "status=%d code=%s", resp.Status, resp.code())

	resp, err = a.raw(ctx, http.MethodPost, "/v1/sandboxes", admin, map[string]any{
		"template": a.cfg.Template, "ttl_seconds": 60, "unknown_field": map[string]any{"ignored": true},
	}, nil)
	if err != nil {
		return err
	}
	var unknownSB client.Sandbox
	_ = resp.decode(&unknownSB)
	if unknownSB.ID != "" {
		a.trackSandbox(a.cli, unknownSB.ID)
	}
	a.Check("unknown JSON fields are ignored on create", resp.Status == 201 && unknownSB.ID != "", "status=%d id=%s", resp.Status, unknownSB.ID)

	// --- methods, auth header variants, error body shape ---
	resp, err = a.raw(ctx, http.MethodPost, "/v1/templates", admin, nil, nil)
	if err != nil {
		return err
	}
	a.Check("wrong method on known route returns JSON 404 not_found", resp.Status == 404 && resp.code() == "not_found", "status=%d code=%s body=%s", resp.Status, resp.code(), truncate(resp.text(), 100))

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes", "", nil, map[string]string{"Authorization": "Bearer"})
	if err != nil {
		return err
	}
	a.Check("empty Bearer credential is 401 unauthorized", resp.Status == 401 && resp.code() == "unauthorized", "status=%d code=%s", resp.Status, resp.code())

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes", "", nil, map[string]string{"Authorization": "Basic dXNlcjpwYXNz"})
	if err != nil {
		return err
	}
	a.Check("Basic auth scheme is rejected with 401", resp.Status == 401 && resp.code() == "unauthorized", "status=%d code=%s", resp.Status, resp.code())

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes", "", nil, map[string]string{"Authorization": "bearer " + admin})
	if err != nil {
		return err
	}
	a.Check("case-insensitive Bearer scheme accepted", resp.Status == 200, "status=%d", resp.Status)

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes?api_key="+admin, "", nil, nil)
	if err != nil {
		return err
	}
	a.Check("API key in query string is not accepted", resp.Status == 401, "status=%d", resp.Status)

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes", admin, nil, map[string]string{"X-Request-Id": "e2e-err-req"})
	if err != nil {
		return err
	}
	a.Check("X-Request-Id echoed on success", resp.Header.Get("X-Request-Id") == "e2e-err-req", "got=%s", resp.Header.Get("X-Request-Id"))

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes/sb_missing", admin, nil, map[string]string{"X-Request-Id": "e2e-404-req"})
	if err != nil {
		return err
	}
	var eb map[string]any
	_ = resp.decode(&eb)
	a.Check("error body has code/message/request_id and echoes X-Request-Id",
		resp.Status == 404 && resp.code() == "sandbox_not_found" && asString(eb["message"]) != "" &&
			asString(eb["request_id"]) == "e2e-404-req" && resp.Header.Get("X-Request-Id") == "e2e-404-req",
		"status=%d code=%s req_id=%s header=%s", resp.Status, resp.code(), asString(eb["request_id"]), resp.Header.Get("X-Request-Id"))

	resp, err = a.raw(ctx, http.MethodGet, "/healthz", "", nil, nil)
	if err != nil {
		return err
	}
	var hz map[string]any
	_ = resp.decode(&hz)
	a.Check("healthz returns matching request_id header and body", resp.Status == 200 && asString(hz["request_id"]) != "" && resp.Header.Get("X-Request-Id") == asString(hz["request_id"]), "status=%d header=%s body=%s", resp.Status, resp.Header.Get("X-Request-Id"), asString(hz["request_id"]))

	// --- internal endpoints are not reachable with API keys ---
	internalCases := []struct {
		method, path string
		key          string
		code         string
	}{
		{http.MethodPost, "/internal/workers/register", "", "invalid_worker_token"},
		{http.MethodPost, "/internal/workers/register", admin, "invalid_worker_token"},
		{http.MethodPost, "/internal/review", admin, "unauthorized"},
		{http.MethodPost, "/internal/execs", admin, "unauthorized"},
		{http.MethodPost, "/internal/egress/resolve", admin, "unauthorized"},
		{http.MethodPost, "/internal/egress/events", admin, "unauthorized"},
		{http.MethodPost, "/internal/workers/w-x/heartbeat", admin, "unauthorized"},
		{http.MethodPost, "/internal/workers/w-x/reconcile", admin, "unauthorized"},
	}
	for _, tc := range internalCases {
		resp, err := a.raw(ctx, tc.method, tc.path, tc.key, map[string]any{}, nil)
		if err != nil {
			return err
		}
		a.Check(fmt.Sprintf("internal %s %s rejects API key (401 %s)", tc.method, tc.path, tc.code), resp.Status == 401 && resp.code() == tc.code, "status=%d code=%s", resp.Status, resp.code())
	}

	// --- list pagination/filter validation ---
	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 120})
	if err != nil {
		return err
	}
	for _, q := range []struct{ query, code string }{
		{"limit=abc", "invalid_request"},
		{"limit=0", "invalid_request"},
		{"limit=-2", "invalid_request"},
		{"cursor=not-a-cursor", "invalid_cursor"},
	} {
		resp, err := a.raw(ctx, http.MethodGet, "/v1/sandboxes?"+q.query, admin, nil, nil)
		if err != nil {
			return err
		}
		a.Check("list sandboxes rejects "+q.query, resp.Status == 400 && resp.code() == q.code, "status=%d code=%s", resp.Status, resp.code())
	}
	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes?limit=1&state=ready&template="+a.cfg.Template, admin, nil, nil)
	if err != nil {
		return err
	}
	var lr struct {
		Sandboxes  []map[string]any `json:"sandboxes"`
		NextCursor string           `json:"next_cursor"`
	}
	_ = resp.decode(&lr)
	a.Check("list sandboxes honors limit/state/template filters", resp.Status == 200 && len(lr.Sandboxes) == 1 && asString(lr.Sandboxes[0]["state"]) == "ready" && asString(lr.Sandboxes[0]["template"]) == a.cfg.Template, "status=%d count=%d", resp.Status, len(lr.Sandboxes))

	// --- not-found / state conflict codes ---
	notFound := []struct {
		method, path string
		body         any
		status       int
		code         string
	}{
		{http.MethodDelete, "/v1/sandboxes/sb_missing", nil, 404, "sandbox_not_found"},
		{http.MethodPost, "/v1/sandboxes/sb_missing/token", nil, 404, "sandbox_not_found"},
		{http.MethodPost, "/v1/sandboxes/sb_missing/snapshot", map[string]any{"name": "x"}, 404, "sandbox_not_found"},
		{http.MethodPost, "/v1/snapshots/snap_missing/fork", map[string]any{"count": 1}, 404, "snapshot_not_found"},
		{http.MethodDelete, "/v1/snapshots/snap_missing", nil, 404, "snapshot_not_found"},
		{http.MethodPost, "/v1/approvals/apr_missing/decide", map[string]any{"approve": true}, 404, "approval_not_found"},
	}
	for _, tc := range notFound {
		resp, err := a.raw(ctx, tc.method, tc.path, admin, tc.body, nil)
		if err != nil {
			return err
		}
		a.Check(fmt.Sprintf("%s %s returns %d %s", tc.method, tc.path, tc.status, tc.code), resp.Status == tc.status && resp.code() == tc.code, "status=%d code=%s", resp.Status, resp.code())
	}

	// --- snapshot name validation ---
	resp, err = a.raw(ctx, http.MethodPost, "/v1/sandboxes/"+sb.ID+"/snapshot", admin, map[string]any{"name": strings.Repeat("n", 201)}, nil)
	if err != nil {
		return err
	}
	a.Check("snapshot name over 200 chars rejected", resp.Status == 400 && resp.code() == "invalid_request", "status=%d code=%s", resp.Status, resp.code())

	// --- query validation for approvals/audit/decisions ---
	for _, q := range []struct{ path, code string }{
		{"/v1/approvals?limit=0", "invalid_request"},
		{"/v1/approvals?limit=abc", "invalid_request"},
		{"/v1/audit?limit=0", "invalid_request"},
		{"/v1/audit?since_id=-1", "invalid_request"},
		{"/v1/audit?since_id=abc", "invalid_request"},
		{"/v1/decisions?limit=0", "invalid_request"},
	} {
		resp, err := a.raw(ctx, http.MethodGet, q.path, admin, nil, nil)
		if err != nil {
			return err
		}
		a.Check("GET "+q.path+" is rejected", resp.Status == 400 && resp.code() == q.code, "status=%d code=%s", resp.Status, resp.code())
	}
	resp, err = a.raw(ctx, http.MethodPost, "/v1/approvals/apr_x/decide", admin, map[string]any{"note": "no approve field"}, nil)
	if err != nil {
		return err
	}
	a.Check("decide approval requires approve field", resp.Status == 400 && resp.code() == "invalid_request", "status=%d code=%s", resp.Status, resp.code())

	// --- file API boundaries ---
	resp, err = a.raw(ctx, http.MethodPut, "/v1/sandboxes/"+sb.ID+"/files", admin, []byte("x"), nil)
	if err != nil {
		return err
	}
	a.Check("file PUT without path query is 400 invalid_request", resp.Status == 400 && resp.code() == "invalid_request", "status=%d code=%s", resp.Status, resp.code())
	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes/"+sb.ID+"/files", admin, nil, nil)
	if err != nil {
		return err
	}
	a.Check("file GET without path query is 400 invalid_request", resp.Status == 400 && resp.code() == "invalid_request", "status=%d code=%s", resp.Status, resp.code())
	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes/"+sb.ID+"/files?path=/workspace/does-not-exist", admin, nil, nil)
	if err != nil {
		return err
	}
	a.Check("file GET missing file is 404 file_read_failed", resp.Status == 404 && resp.code() == "file_read_failed", "status=%d code=%s", resp.Status, resp.code())
	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes/"+sb.ID+"/files?list=1&path=/workspace/no-such-dir", admin, nil, nil)
	if err != nil {
		return err
	}
	a.Check("file list missing dir is 404 file_list_failed", resp.Status == 404 && resp.code() == "file_list_failed", "status=%d code=%s", resp.Status, resp.code())
	resp, err = a.raw(ctx, http.MethodPut, "/v1/sandboxes/"+sb.ID+"/files?path=/workspace/../../etc/e2e-escape", admin, []byte("x"), nil)
	if err != nil {
		return err
	}
	a.Check("file PUT traversal is rejected", resp.Status >= 400 && resp.Status < 500, "status=%d code=%s body=%s", resp.Status, resp.code(), truncate(resp.text(), 100))
	bigFile := bytes.Repeat([]byte("B"), (16<<20)+1)
	resp, err = a.raw(ctx, http.MethodPut, "/v1/sandboxes/"+sb.ID+"/files?path=/workspace/too-big.bin", admin, bigFile, nil)
	if err != nil {
		return err
	}
	a.Check("file PUT over 16MiB is 413 file_too_large", resp.Status == 413 && resp.code() == "file_too_large", "status=%d code=%s", resp.Status, resp.code())

	// --- policy validation leaves the active policy untouched ---
	_, _, beforeDigest, err := a.policyDoc(ctx, admin)
	if err != nil {
		return err
	}
	invalidPolicies := []struct {
		name string
		body any
	}{
		{"unknown top-level field", map[string]any{"version": 1, "bogus": true}},
		{"malformed yaml", []byte("version: [1\nrules: :")},
		{"invalid rule action", map[string]any{"version": 1, "rules": []any{map[string]any{"id": "r1", "match": map[string]any{"argv0_in": []any{"echo"}}, "action": "nuke"}}}},
		{"duplicate rule id", map[string]any{"version": 1, "rules": []any{
			map[string]any{"id": "dup", "match": map[string]any{"argv0_in": []any{"echo"}}, "action": "allow"},
			map[string]any{"id": "dup", "match": map[string]any{"argv0_in": []any{"ls"}}, "action": "allow"},
		}}},
		{"unsupported version", map[string]any{"version": 2}},
		{"empty rule match", map[string]any{"version": 1, "rules": []any{map[string]any{"id": "empty", "match": map[string]any{}, "action": "deny"}}}},
		{"invalid egress default", map[string]any{"version": 1, "egress": map[string]any{"default": "maybe"}}},
	}
	for _, tc := range invalidPolicies {
		var body []byte
		var ct string
		switch b := tc.body.(type) {
		case []byte:
			body, ct = b, "application/yaml"
		default:
			body, _ = json.Marshal(b)
			ct = "application/json"
		}
		resp, err := a.raw(ctx, http.MethodPut, "/v1/policies", admin, body, map[string]string{"Content-Type": ct})
		if err != nil {
			return err
		}
		a.Check("policy PUT rejects "+tc.name, resp.Status == 400 && resp.code() == "invalid_policy", "status=%d code=%s body=%s", resp.Status, resp.code(), truncate(resp.text(), 120))
	}
	_, _, afterDigest, err := a.policyDoc(ctx, admin)
	if err != nil {
		return err
	}
	a.Check("rejected policy updates leave active digest unchanged", beforeDigest == afterDigest, "before=%s after=%s", truncate(beforeDigest, 16), truncate(afterDigest, 16))

	// --- renew token on stopped sandbox ---
	if err := a.cli.DeleteSandbox(ctx, sb.ID); err != nil {
		return err
	}
	resp, err = a.raw(ctx, http.MethodPost, "/v1/sandboxes/"+sb.ID+"/token", admin, nil, nil)
	if err != nil {
		return err
	}
	a.Check("renew token on stopped sandbox is 409 sandbox_not_active", resp.Status == 409 && resp.code() == "sandbox_not_active", "status=%d code=%s", resp.Status, resp.code())
	return nil
}

// scenAuthScopeMatrix verifies scope enforcement across every public route
// and cross-tenant isolation for all tenant-scoped resources.
func scenAuthScopeMatrix(ctx context.Context, a *Agent) error {
	if a.limited == nil {
		return skipf("AIRLOCK_LIMITED_API_KEY not set")
	}
	if a.other == nil {
		return skipf("AIRLOCK_OTHER_API_KEY not set")
	}

	// Every route with the scope it requires.
	type route struct {
		method, path string
		body         any
		scope        string // "" = any authenticated principal
	}
	routes := []route{
		{http.MethodGet, "/v1/templates", nil, "sandbox:rw"},
		{http.MethodGet, "/v1/sandboxes", nil, "sandbox:rw"},
		{http.MethodGet, "/v1/snapshots", nil, "sandbox:rw"},
		{http.MethodGet, "/v1/policies", nil, "sandbox:rw"},
		{http.MethodGet, "/v1/approvals", nil, "approval:write"},
		{http.MethodGet, "/v1/audit", nil, "audit:read"},
		{http.MethodGet, "/v1/decisions", nil, "audit:read"},
		{http.MethodGet, "/metrics", nil, "admin"},
	}
	keyProfiles := []struct {
		name string
		key  string
		has  map[string]bool
	}{
		{"limited(sandbox:rw)", a.cfg.LimitedKey, map[string]bool{"sandbox:rw": true}},
		{"approver(sandbox:rw,approval:write,audit:read)", a.cfg.ApproverKey, map[string]bool{"sandbox:rw": true, "approval:write": true, "audit:read": true}},
		{"other-tenant(sandbox:rw,approval:write,audit:read)", a.cfg.OtherKey, map[string]bool{"sandbox:rw": true, "approval:write": true, "audit:read": true}},
	}
	for _, kp := range keyProfiles {
		for _, r := range routes {
			resp, err := a.raw(ctx, r.method, r.path, kp.key, r.body, nil)
			if err != nil {
				return err
			}
			if kp.has[r.scope] || kp.has["admin"] {
				a.Check(fmt.Sprintf("%s can GET %s", kp.name, r.path), resp.Status == 200, "status=%d code=%s", resp.Status, resp.code())
			} else {
				a.Check(fmt.Sprintf("%s forbidden on GET %s", kp.name, r.path), resp.Status == 403 && resp.code() == "insufficient_scope", "status=%d code=%s", resp.Status, resp.code())
			}
		}
		// Policy write requires policy:write/admin.
		resp, err := a.raw(ctx, http.MethodPut, "/v1/policies", kp.key, map[string]any{"version": 1}, nil)
		if err != nil {
			return err
		}
		a.Check(kp.name+" forbidden on PUT /v1/policies", resp.Status == 403 && resp.code() == "insufficient_scope", "status=%d code=%s", resp.Status, resp.code())
		// Approvals decide requires approval:write.
		resp, err = a.raw(ctx, http.MethodPost, "/v1/approvals/apr_x/decide", kp.key, map[string]any{"approve": true}, nil)
		if err != nil {
			return err
		}
		if kp.has["approval:write"] {
			a.Check(kp.name+" passes approval:write gate (404 approval_not_found)", resp.Status == 404 && resp.code() == "approval_not_found", "status=%d code=%s", resp.Status, resp.code())
		} else {
			a.Check(kp.name+" forbidden on approval decide", resp.Status == 403 && resp.code() == "insufficient_scope", "status=%d code=%s", resp.Status, resp.code())
		}
	}

	// Global policy write requires admin even with policy:write scope.
	if a.quota != nil {
		resp, err := a.raw(ctx, http.MethodPut, "/v1/policies?global=true", a.cfg.QuotaKey, map[string]any{"version": 1}, nil)
		if err != nil {
			return err
		}
		a.Check("non-admin policy:write key cannot write global policy", resp.Status == 403 && resp.code() == "insufficient_scope", "status=%d code=%s", resp.Status, resp.code())
	}

	// Token type confusion: sandbox token is not an API key.
	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}
	resp, err := a.raw(ctx, http.MethodGet, "/v1/sandboxes", sb.SandboxToken, nil, nil)
	if err != nil {
		return err
	}
	a.Check("sandbox token is rejected as an API key", resp.Status == 401 && resp.code() == "unauthorized", "status=%d code=%s", resp.Status, resp.code())

	// Set up t1 resources for isolation checks.
	if err := a.cli.WriteFile(ctx, sb.ID, "/workspace/iso.txt", []byte("tenant-t1\n"), "0644"); err != nil {
		return err
	}
	snap, err := a.cli.CreateSnapshot(ctx, sb.ID, "iso-snap")
	if err != nil {
		return fmt.Errorf("create snapshot: %w", err)
	}
	a.trackSnapshot(snap.ID)
	approvalID := ""
	if _, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"pip", "install", "--no-index", "--find-links", "/opt/wheels", "--target", "/workspace/iso-site", "airlock-demo"}, TimeoutMS: 30000}); xerr != nil {
		if ae, ok := client.IsApprovalRequired(xerr); ok {
			approvalID = ae.ApprovalID
		}
	}
	a.Check("t1 setup created a pending approval", approvalID != "", "approval_id=%s", approvalID)
	if approvalID != "" {
		a.onCleanup(func(ctx context.Context) {
			_, _ = a.cli.DecideApproval(ctx, approvalID, false, "e2e cleanup")
		})
	}
	// Produce a guardrail decision for t1.
	_, _ = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"sh", "-c", "rm -rf /"}, TimeoutMS: 10000})

	// Cross-tenant sandbox/resource access returns 404.
	crossCases := []struct {
		name   string
		method string
		path   string
		body   any
		code   string
	}{
		{"get sandbox", http.MethodGet, "/v1/sandboxes/" + sb.ID, nil, "sandbox_not_found"},
		{"delete sandbox", http.MethodDelete, "/v1/sandboxes/" + sb.ID, nil, "sandbox_not_found"},
		{"renew sandbox token", http.MethodPost, "/v1/sandboxes/" + sb.ID + "/token", nil, "sandbox_not_found"},
		{"snapshot sandbox", http.MethodPost, "/v1/sandboxes/" + sb.ID + "/snapshot", map[string]any{"name": "x"}, "sandbox_not_found"},
		{"read file", http.MethodGet, "/v1/sandboxes/" + sb.ID + "/files?path=/workspace/iso.txt", nil, "sandbox_not_found"},
		{"write file", http.MethodPut, "/v1/sandboxes/" + sb.ID + "/files?path=/workspace/iso.txt", []byte("pwn"), "sandbox_not_found"},
		{"list files", http.MethodGet, "/v1/sandboxes/" + sb.ID + "/files?list=1&path=/workspace", nil, "sandbox_not_found"},
		{"fork snapshot", http.MethodPost, "/v1/snapshots/" + snap.ID + "/fork", map[string]any{"count": 1}, "snapshot_not_found"},
		{"delete snapshot", http.MethodDelete, "/v1/snapshots/" + snap.ID, nil, "snapshot_not_found"},
	}
	for _, tc := range crossCases {
		resp, err := a.raw(ctx, tc.method, tc.path, a.cfg.OtherKey, tc.body, nil)
		if err != nil {
			return err
		}
		a.Check("cross-tenant "+tc.name+" returns 404 "+tc.code, resp.Status == 404 && resp.code() == tc.code, "status=%d code=%s", resp.Status, resp.code())
	}
	if approvalID != "" {
		resp, err := a.raw(ctx, http.MethodPost, "/v1/approvals/"+approvalID+"/decide", a.cfg.OtherKey, map[string]any{"approve": true}, nil)
		if err != nil {
			return err
		}
		a.Check("cross-tenant approval decide returns 404 approval_not_found", resp.Status == 404 && resp.code() == "approval_not_found", "status=%d code=%s", resp.Status, resp.code())
	}

	// List endpoints must not leak t1 rows to t2.
	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes?limit=500", a.cfg.OtherKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("cross-tenant sandbox list hides t1 sandbox", resp.Status == 200 && !strings.Contains(resp.text(), sb.ID), "status=%d leaked=%v", resp.Status, strings.Contains(resp.text(), sb.ID))

	resp, err = a.raw(ctx, http.MethodGet, "/v1/snapshots?include_deleted=1", a.cfg.OtherKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("cross-tenant snapshot list hides t1 snapshot", resp.Status == 200 && !strings.Contains(resp.text(), snap.ID), "status=%d leaked=%v", resp.Status, strings.Contains(resp.text(), snap.ID))

	if approvalID != "" {
		resp, err = a.raw(ctx, http.MethodGet, "/v1/approvals?limit=500", a.cfg.OtherKey, nil, nil)
		if err != nil {
			return err
		}
		a.Check("cross-tenant approval list hides t1 approval", resp.Status == 200 && !strings.Contains(resp.text(), approvalID), "status=%d leaked=%v", resp.Status, strings.Contains(resp.text(), approvalID))
	}

	resp, err = a.raw(ctx, http.MethodGet, "/v1/audit?sandbox_id="+sb.ID+"&limit=500", a.cfg.OtherKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("cross-tenant audit query for t1 sandbox is empty", resp.Status == 200 && strings.Contains(resp.text(), `"events":[]`), "status=%d body=%s", resp.Status, truncate(resp.text(), 160))

	resp, err = a.raw(ctx, http.MethodGet, "/v1/decisions?sandbox_id="+sb.ID+"&limit=500", a.cfg.OtherKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("cross-tenant decisions query for t1 sandbox is empty", resp.Status == 200 && strings.Contains(resp.text(), `"decisions":[]`), "status=%d body=%s", resp.Status, truncate(resp.text(), 160))

	// Tenant identity in listings.
	resp, err = a.raw(ctx, http.MethodGet, "/v1/audit?limit=500", a.cfg.OtherKey, nil, nil)
	if err != nil {
		return err
	}
	var otherAudit struct {
		Events []client.AuditEvent `json:"events"`
	}
	_ = resp.decode(&otherAudit)
	foreign := 0
	for _, ev := range otherAudit.Events {
		if ev.TenantID != "" && ev.TenantID != "t2" {
			foreign++
		}
	}
	a.Check("t2 audit stream contains only t2 events", resp.Status == 200 && foreign == 0, "events=%d foreign=%d", len(otherAudit.Events), foreign)

	resp, err = a.raw(ctx, http.MethodGet, "/v1/decisions?limit=500", a.cfg.OtherKey, nil, nil)
	if err != nil {
		return err
	}
	var otherDec struct {
		Decisions []map[string]any `json:"decisions"`
	}
	_ = resp.decode(&otherDec)
	foreignDec := 0
	for _, d := range otherDec.Decisions {
		if asString(d["tenant_id"]) != "" && asString(d["tenant_id"]) != "t2" {
			foreignDec++
		}
	}
	a.Check("t2 decisions stream contains only t2 decisions", resp.Status == 200 && foreignDec == 0, "decisions=%d foreign=%d", len(otherDec.Decisions), foreignDec)

	resp, err = a.raw(ctx, http.MethodGet, "/v1/policies", a.cfg.OtherKey, nil, nil)
	if err != nil {
		return err
	}
	var otherPolicy struct {
		TenantID string `json:"tenant_id"`
	}
	_ = resp.decode(&otherPolicy)
	a.Check("t2 policy read reports t2 tenant_id", resp.Status == 200 && otherPolicy.TenantID == "t2", "status=%d tenant=%s", resp.Status, otherPolicy.TenantID)
	return nil
}

// scenCLIFlows drives the operator CLI through approval listing/deciding and
// error paths, verifying exit codes and output.
func scenCLIFlows(ctx context.Context, a *Agent) error {
	if _, err := os.Stat(a.cfg.CLIBin); err != nil {
		return skipf("cli binary %q not found: %v", a.cfg.CLIBin, err)
	}
	if a.cfg.ApproverKey == "" {
		return skipf("AIRLOCK_APPROVER_API_KEY not set")
	}
	runCLI := func(key string, args ...string) (string, string, int) {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, a.cfg.CLIBin, args...)
		cmd.Env = append(os.Environ(), "AIRLOCK_URL="+a.cfg.BaseURL, "AIRLOCK_API_KEY="+key)
		var out, errb bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errb
		err := cmd.Run()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		return out.String(), errb.String(), code
	}

	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}
	trigger := func(target string) (string, error) {
		cmd := []string{"pip", "install", "--no-index", "--find-links", "/opt/wheels", "--target", target, "airlock-demo"}
		_, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: cmd, TimeoutMS: 30000})
		if ae, ok := client.IsApprovalRequired(xerr); ok {
			return ae.ApprovalID, nil
		}
		return "", fmt.Errorf("expected approval_required, got %v", xerr)
	}

	ap1, err := trigger("/workspace/cli-site-1")
	if err != nil {
		return err
	}
	a.onCleanup(func(ctx context.Context) { _, _ = a.cli.DecideApproval(ctx, ap1, false, "e2e cleanup") })

	out, errOut, code := runCLI(a.cfg.ApproverKey, "approvals", "ls", "--status", "pending")
	a.Check("CLI approvals ls lists pending approval", code == 0 && strings.Contains(out, ap1) && strings.Contains(out, "pending"), "exit=%d out=%s err=%s", code, truncate(out, 200), truncate(errOut, 120))

	out, errOut, code = runCLI(a.cfg.ApproverKey, "approvals", "approve", ap1, "--note", "cli-approved")
	a.Check("CLI approvals approve succeeds", code == 0 && strings.Contains(out, ap1) && strings.Contains(out, "approved"), "exit=%d out=%s err=%s", code, truncate(out, 200), truncate(errOut, 120))

	dec, derr := a.approver.DecideApproval(ctx, ap1, true, "should conflict")
	_, dcode, _ := apiErrorInfo(derr)
	a.Check("API sees approval already approved (409 approval_not_pending)", dec.ID == "" && dcode == "approval_not_pending", "err=%v code=%s", derr, dcode)

	cmd1 := []string{"pip", "install", "--no-index", "--find-links", "/opt/wheels", "--target", "/workspace/cli-site-1", "airlock-demo"}
	res, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: cmd1, TimeoutMS: 120000})
	a.Check("CLI-approved command executes", xerr == nil && res.ExitCode == 0, "err=%v exit=%d stderr=%s", xerr, res.ExitCode, truncate(res.Stderr, 160))

	ap2, err := trigger("/workspace/cli-site-2")
	if err != nil {
		return err
	}
	a.onCleanup(func(ctx context.Context) { _, _ = a.cli.DecideApproval(ctx, ap2, false, "e2e cleanup") })
	out, errOut, code = runCLI(a.cfg.ApproverKey, "approvals", "deny", "--note", "cli-denied", ap2)
	a.Check("CLI approvals deny accepts note before id", code == 0 && strings.Contains(out, ap2) && strings.Contains(out, "denied"), "exit=%d out=%s err=%s", code, truncate(out, 200), truncate(errOut, 120))

	out, _, code = runCLI(a.cfg.ApproverKey, "approvals", "ls", "--status", "all")
	a.Check("CLI approvals ls --status all shows approved and denied", code == 0 && strings.Contains(out, ap1) && strings.Contains(out, ap2) && strings.Contains(out, "approved") && strings.Contains(out, "denied"), "exit=%d out=%s", code, truncate(out, 240))

	// Error paths.
	out, errOut, code = runCLI(a.cfg.ApproverKey, "approvals", "approve", "apr_missing")
	a.Check("CLI approve unknown id exits 1 with 404 approval_not_found", code == 1 && strings.Contains(errOut, "404") && strings.Contains(errOut, "approval_not_found"), "exit=%d out=%s err=%s", code, truncate(out, 120), truncate(errOut, 200))

	_, errOut, code = runCLI(a.cfg.LimitedKey, "approvals", "ls")
	a.Check("CLI with sandbox:rw key exits 1 with 403 insufficient_scope", code == 1 && strings.Contains(errOut, "403") && strings.Contains(errOut, "insufficient_scope"), "exit=%d err=%s", code, truncate(errOut, 200))

	_, errOut, code = runCLI("", "approvals", "ls")
	a.Check("CLI without API key exits 1 with 401", code == 1 && strings.Contains(errOut, "401"), "exit=%d err=%s", code, truncate(errOut, 200))

	_, errOut, code = runCLI(a.cfg.ApproverKey, "unknown", "command")
	a.Check("CLI unknown command exits 1 with usage", code == 1 && strings.Contains(errOut, "usage:"), "exit=%d err=%s", code, truncate(errOut, 200))

	_, errOut, code = runCLI(a.cfg.ApproverKey, "approvals", "approve", ap1, "--bogus")
	a.Check("CLI unknown flag exits 1", code == 1 && strings.Contains(errOut, "unknown flag"), "exit=%d err=%s", code, truncate(errOut, 200))

	// --url flag overrides env.
	cmd := exec.CommandContext(ctx, a.cfg.CLIBin, "--url", a.cfg.BaseURL, "--api-key", a.cfg.ApproverKey, "approvals", "ls")
	cmd.Env = append(os.Environ(), "AIRLOCK_URL=http://127.0.0.1:1")
	outBytes, cerr := cmd.CombinedOutput()
	a.Check("CLI --url/--api-key flags override environment", cerr == nil && (strings.Contains(string(outBytes), "ID") || strings.Contains(string(outBytes), "no approvals")), "err=%v out=%s", cerr, truncate(string(outBytes), 160))
	return nil
}
