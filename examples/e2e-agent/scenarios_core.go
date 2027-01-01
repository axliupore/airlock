package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/axliupore/airlock/pkg/client"
)

func scenControlHealthAuth(ctx context.Context, a *Agent) error {
	resp, err := a.raw(ctx, http.MethodGet, "/healthz", "", nil, nil)
	if err != nil {
		return err
	}
	var hz map[string]any
	_ = resp.decode(&hz)
	a.Check("healthz returns ok", resp.Status == 200 && asString(hz["status"]) == "ok", "status=%d body=%s", resp.Status, truncate(resp.text(), 120))

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes", "", nil, nil)
	if err != nil {
		return err
	}
	a.Check("unauthenticated request is 401 unauthorized", resp.Status == 401 && resp.code() == "unauthorized", "status=%d code=%s", resp.Status, resp.code())

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes", "ak_bogus_key", nil, nil)
	if err != nil {
		return err
	}
	a.Check("bogus API key is 401", resp.Status == 401, "status=%d", resp.Status)

	resp, err = a.raw(ctx, http.MethodGet, "/v1/templates", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	var templates []map[string]any
	_ = resp.decode(&templates)
	hasPython := false
	for _, t := range templates {
		if asString(t["name"]) == "python" {
			hasPython = true
		}
	}
	a.Check("templates list includes python", resp.Status == 200 && hasPython, "status=%d templates=%d", resp.Status, len(templates))

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes", a.cfg.APIKey, nil, map[string]string{"X-Request-Id": "e2e-req-fixed"})
	if err != nil {
		return err
	}
	a.Check("X-Request-Id echoed", resp.Header.Get("X-Request-Id") == "e2e-req-fixed", "got=%s", resp.Header.Get("X-Request-Id"))

	resp, err = a.raw(ctx, http.MethodGet, "/v1/no-such-route", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("unknown route is 404 not_found", resp.Status == 404 && resp.code() == "not_found", "status=%d code=%s", resp.Status, resp.code())

	resp, err = a.raw(ctx, http.MethodGet, "/metrics", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("metrics readable with admin key", resp.Status == 200 && bytes.Contains(resp.Body, []byte("airlock_")), "status=%d bytes=%d", resp.Status, len(resp.Body))

	resp, err = a.raw(ctx, http.MethodPost, "/v1/sandboxes", a.cfg.APIKey, []byte("{not json"), map[string]string{"Content-Type": "application/json"})
	if err != nil {
		return err
	}
	a.Check("invalid JSON body is 400 invalid_json", resp.Status == 400 && resp.code() == "invalid_json", "status=%d code=%s", resp.Status, resp.code())

	resp, err = a.raw(ctx, http.MethodPost, "/v1/sandboxes", a.cfg.APIKey, []byte(`{"template":"python"}`), map[string]string{"Content-Type": "text/plain"})
	if err != nil {
		return err
	}
	a.Check("wrong content type is 415 invalid_content_type", resp.Status == 415 && resp.code() == "invalid_content_type", "status=%d code=%s", resp.Status, resp.code())

	if a.limited == nil {
		a.Note("limited_key", "skipped: AIRLOCK_LIMITED_API_KEY not set")
		return nil
	}
	denied := []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/v1/audit", nil},
		{http.MethodGet, "/v1/approvals", nil},
		{http.MethodGet, "/metrics", nil},
		{http.MethodPut, "/v1/policies", map[string]any{"version": 1}},
	}
	for _, tc := range denied {
		resp, err := a.raw(ctx, tc.method, tc.path, a.cfg.LimitedKey, tc.body, nil)
		if err != nil {
			return err
		}
		a.Check(fmt.Sprintf("sandbox:rw-only key forbidden on %s %s", tc.method, tc.path), resp.Status == 403 && resp.code() == "insufficient_scope", "status=%d code=%s", resp.Status, resp.code())
	}
	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes", a.cfg.LimitedKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("sandbox:rw-only key can list sandboxes", resp.Status == 200, "status=%d", resp.Status)
	return nil
}

func scenPolicyBaseline(ctx context.Context, a *Agent) error {
	resp, err := a.raw(ctx, http.MethodGet, "/v1/policies", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	if !a.Check("policy readable", resp.Status == 200, "status=%d", resp.Status) {
		return fmt.Errorf("get policy failed: %s", truncate(resp.text(), 200))
	}
	var pr struct {
		Policy   map[string]any `json:"policy"`
		Digest   string         `json:"digest"`
		TenantID string         `json:"tenant_id"`
	}
	if err := resp.decode(&pr); err != nil {
		return err
	}
	a.Check("policy has canonical digest", len(pr.Digest) == 64 && pr.TenantID != "", "digest_len=%d tenant=%s", len(pr.Digest), pr.TenantID)
	a.Check("default network is none", asString(mget(pr.Policy, "defaults", "network")) == "none", "network=%s", asString(mget(pr.Policy, "defaults", "network")))
	tags := asMap(mget(pr.Policy, "defaults", "on_static_tags"))
	a.Check("static tag policy maps risky tags", asString(tags["exfil"]) == "require_approval" && asString(tags["miner"]) == "deny" && asString(tags["network_install"]) == "require_approval", "exfil=%s miner=%s network_install=%s", asString(tags["exfil"]), asString(tags["miner"]), asString(tags["network_install"]))
	_, hasDistinct := asMap(mget(pr.Policy, "defaults"))["require_distinct_approver"]
	a.Check("require_distinct_approver setting present", hasDistinct, "present=%v", hasDistinct)
	hosts := asSlice(mget(pr.Policy, "egress", "allow_hosts"))
	a.Check("egress allow_hosts configured", len(hosts) > 0, "hosts=%v", hosts)

	if a.limited != nil {
		resp, err := a.raw(ctx, http.MethodGet, "/v1/policies", a.cfg.LimitedKey, nil, nil)
		if err != nil {
			return err
		}
		a.Check("sandbox:rw key can read policy", resp.Status == 200, "status=%d", resp.Status)
	}
	return nil
}

func scenSandboxLifecycle(ctx context.Context, a *Agent) error {
	sb, err := a.cli.CreateSandbox(ctx, client.CreateSandboxOptions{
		Template:   a.cfg.Template,
		TTLSeconds: 300,
		Env:        map[string]string{"E2E_ENV": "from-create"},
		Workdir:    "/workspace",
	})
	if err != nil {
		return fmt.Errorf("create sandbox: %w", err)
	}
	a.trackSandbox(a.cli, sb.ID)
	a.Check("create returns ready sandbox with token", sb.State == "ready" && sb.ID != "" && sb.ExecURL != "" && sb.SandboxToken != "" && sb.ExpiresAt.After(time.Now()), "id=%s state=%s exec_url=%s", sb.ID, sb.State, sb.ExecURL)

	got, err := a.cli.GetSandbox(ctx, sb.ID)
	a.Check("get sandbox returns same ready sandbox", err == nil && got.ID == sb.ID && got.State == "ready" && got.Template == a.cfg.Template, "err=%v state=%s template=%s", err, got.State, got.Template)

	list, err := a.cli.ListSandboxes(ctx)
	found := false
	for _, x := range list {
		if x.ID == sb.ID {
			found = true
		}
	}
	a.Check("list sandboxes contains new sandbox", err == nil && found, "err=%v count=%d", err, len(list))

	renewed, err := a.cli.RenewToken(ctx, sb.ID)
	a.Check("renew token returns token and exec_url", err == nil && renewed.SandboxToken != "" && renewed.ExecURL != "", "err=%v", err)
	if err == nil {
		sb2 := sb
		sb2.SandboxToken = renewed.SandboxToken
		sb2.ExecURL = renewed.ExecURL
		res, xerr := a.cli.Exec(ctx, sb2, client.ExecOptions{Cmd: []string{"echo", "renewed-ok"}, TimeoutMS: 15000})
		a.Check("exec with renewed token works", xerr == nil && res.ExitCode == 0 && strings.TrimSpace(res.Stdout) == "renewed-ok", "err=%v stdout=%q", xerr, res.Stdout)
	}

	resp, err := a.raw(ctx, http.MethodDelete, "/v1/sandboxes/"+sb.ID, a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	var del map[string]any
	_ = resp.decode(&del)
	a.Check("delete sandbox returns stopped", resp.Status == 200 && asString(del["state"]) == "stopped", "status=%d body=%s", resp.Status, truncate(resp.text(), 160))

	err = a.cli.DeleteSandbox(ctx, sb.ID)
	a.Check("second delete is idempotent", err == nil, "err=%v", err)

	got, err = a.cli.GetSandbox(ctx, sb.ID)
	a.Check("deleted sandbox state is stopped", err == nil && got.State == "stopped", "err=%v state=%s", err, got.State)

	resp, err = a.raw(ctx, http.MethodGet, "/v1/sandboxes/sb_does_not_exist", a.cfg.APIKey, nil, nil)
	if err != nil {
		return err
	}
	a.Check("unknown sandbox is 404 sandbox_not_found", resp.Status == 404 && resp.code() == "sandbox_not_found", "status=%d code=%s", resp.Status, resp.code())

	_, xerr := a.cli.Exec(ctx, client.Sandbox{ID: sb.ID}, client.ExecOptions{Cmd: []string{"echo", "x"}})
	a.Check("exec on deleted sandbox fails", xerr != nil, "err=%v", xerr)
	return nil
}

func scenIdempotentCreate(ctx context.Context, a *Agent) error {
	key := fmt.Sprintf("e2e-idem-%d", time.Now().UnixNano())
	body := map[string]any{"template": a.cfg.Template, "ttl_seconds": 300}
	hdr := map[string]string{"Idempotency-Key": key}

	r1, err := a.raw(ctx, http.MethodPost, "/v1/sandboxes", a.cfg.APIKey, body, hdr)
	if err != nil {
		return err
	}
	var s1 client.Sandbox
	_ = r1.decode(&s1)
	a.trackSandbox(a.cli, s1.ID)
	a.Check("first idempotent create returns 201", r1.Status == 201 && s1.ID != "", "status=%d id=%s", r1.Status, s1.ID)

	r2, err := a.raw(ctx, http.MethodPost, "/v1/sandboxes", a.cfg.APIKey, body, hdr)
	if err != nil {
		return err
	}
	var s2 client.Sandbox
	_ = r2.decode(&s2)
	a.Check("replayed create returns same sandbox id", r2.Status == 201 && s2.ID == s1.ID && s1.ID != "", "status=%d id1=%s id2=%s", r2.Status, s1.ID, s2.ID)
	a.Check("replayed create re-mints a sandbox token", s2.SandboxToken != "" && s2.ExecURL != "", "token_len=%d", len(s2.SandboxToken))

	r3, err := a.raw(ctx, http.MethodPost, "/v1/sandboxes", a.cfg.APIKey, body, map[string]string{"Idempotency-Key": key + "-other"})
	if err != nil {
		return err
	}
	var s3 client.Sandbox
	_ = r3.decode(&s3)
	a.trackSandbox(a.cli, s3.ID)
	a.Check("different Idempotency-Key creates a distinct sandbox", r3.Status == 201 && s3.ID != "" && s3.ID != s1.ID, "status=%d id=%s", r3.Status, s3.ID)

	list, err := a.cli.ListSandboxes(ctx)
	count := 0
	for _, x := range list {
		if x.ID == s1.ID {
			count++
		}
	}
	a.Check("replay did not create a duplicate sandbox row", err == nil && count == 1, "err=%v occurrences=%d", err, count)
	return nil
}

func scenConcurrentSandboxes(ctx context.Context, a *Agent) error {
	const n = 8
	type outcome struct {
		id     string
		err    error
		stdout string
		exit   int
	}
	outcomes := make([]outcome, n)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < n; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o outcome
			sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{Template: a.cfg.Template, TTLSeconds: 300})
			if err != nil {
				o.err = fmt.Errorf("create: %w", err)
				outcomes[i] = o
				return
			}
			o.id = sb.ID
			res, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{
				Cmd:       []string{"python3", "-c", fmt.Sprintf("print('sb-%d')", i)},
				TimeoutMS: 30000,
			})
			if xerr != nil {
				o.err = fmt.Errorf("exec: %w", xerr)
			} else {
				o.exit = res.ExitCode
				o.stdout = strings.TrimSpace(res.Stdout)
			}
			if derr := a.cli.DeleteSandbox(ctx, sb.ID); derr != nil && o.err == nil {
				o.err = fmt.Errorf("delete: %w", derr)
			}
			outcomes[i] = o
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	a.Note("parallel_create_exec_destroy_ms", elapsed.Milliseconds())

	created, succeeded, failed := 0, 0, 0
	var failures []string
	for i, o := range outcomes {
		if o.id != "" {
			created++
		}
		if o.err != nil || o.exit != 0 || o.stdout != fmt.Sprintf("sb-%d", i) {
			failed++
			failures = append(failures, fmt.Sprintf("%d:%v exit=%d stdout=%q", i, o.err, o.exit, o.stdout))
		} else {
			succeeded++
		}
	}
	a.Check("8 parallel sandboxes created", created == n, "created=%d", created)
	a.Check("8 parallel execs returned isolated output", succeeded == n, "succeeded=%d failed=%d failures=%s", succeeded, failed, strings.Join(failures, "; "))
	a.Check("parallel workload finished within 60s", elapsed < 60*time.Second, "elapsed=%s", elapsed.Round(time.Millisecond))
	return nil
}

func scenFileAPI(ctx context.Context, a *Agent) error {
	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}

	text := []byte("hello airlock\nline2\n")
	werr := a.cli.WriteFile(ctx, sb.ID, "/workspace/hello.txt", text, "0644")
	read, rerr := a.cli.ReadFile(ctx, sb.ID, "/workspace/hello.txt")
	a.Check("text file write/read roundtrip", werr == nil && rerr == nil && bytes.Equal(read, text), "werr=%v rerr=%v", werr, rerr)

	bin := []byte{0x00, 0x01, 0x02, 0xff, 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}
	werr = a.cli.WriteFile(ctx, sb.ID, "/workspace/data.bin", bin, "0600")
	read, rerr = a.cli.ReadFile(ctx, sb.ID, "/workspace/data.bin")
	a.Check("binary file write/read roundtrip", werr == nil && rerr == nil && bytes.Equal(read, bin), "werr=%v rerr=%v", werr, rerr)

	script := []byte("#!/bin/sh\necho script-ok\n")
	werr = a.cli.WriteFile(ctx, sb.ID, "/workspace/run.sh", script, "0755")
	res, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"/workspace/run.sh"}, TimeoutMS: 15000})
	a.Check("file mode 0755 preserved and executable", werr == nil && xerr == nil && res.ExitCode == 0 && strings.TrimSpace(res.Stdout) == "script-ok", "werr=%v xerr=%v exit=%d stdout=%q", werr, xerr, res.ExitCode, res.Stdout)

	entries, lerr := a.cli.ListFiles(ctx, sb.ID, "/workspace")
	byName := map[string]client.FileInfo{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	a.Check("list files reports names, sizes and types", lerr == nil && byName["hello.txt"].Size == int64(len(text)) && byName["data.bin"].Size == int64(len(bin)) && byName["run.sh"].Size == int64(len(script)) && !byName["hello.txt"].IsDir, "err=%v entries=%d", lerr, len(entries))

	terr := a.cli.WriteFile(ctx, sb.ID, "/workspace/../etc/e2e-evil", []byte("x"), "0644")
	a.Check("write path traversal rejected", terr != nil, "err=%v", terr)
	_, terr = a.cli.ReadFile(ctx, sb.ID, "/workspace/../etc/passwd")
	a.Check("read path traversal rejected", terr != nil, "err=%v", terr)

	res, xerr = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"ln", "-sf", "/etc/passwd", "/workspace/link"}, TimeoutMS: 10000})
	if xerr != nil {
		return fmt.Errorf("create symlink: %w", xerr)
	}
	serr := a.cli.WriteFile(ctx, sb.ID, "/workspace/link", []byte("PWNED"), "0644")
	passwd, _ := a.cli.ReadFile(ctx, sb.ID, "/etc/passwd")
	a.Check("write through symlink refused", serr != nil && !bytes.Contains(passwd, []byte("PWNED")), "err=%v", serr)

	rootFile, rerr := a.cli.ReadFile(ctx, sb.ID, "/etc/passwd")
	a.Check("read inside sandbox rootfs allowed", rerr == nil && bytes.Contains(rootFile, []byte("root")), "err=%v bytes=%d", rerr, len(rootFile))

	big := bytes.Repeat([]byte("A"), (16<<20)+1)
	lerr = a.cli.WriteFile(ctx, sb.ID, "/workspace/too-big.bin", big, "0644")
	a.Check("oversized file write rejected", lerr != nil, "err=%v", lerr)
	return nil
}

func scenExecSemantics(ctx context.Context, a *Agent) error {
	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300, Env: map[string]string{"BASE_ENV": "base"}})
	if err != nil {
		return err
	}

	res, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{
		Cmd:       []string{"python3", "-c", "import sys; print('out-line'); print('err-line', file=sys.stderr)"},
		TimeoutMS: 15000,
	})
	a.Check("stdout and stderr separated", xerr == nil && strings.TrimSpace(res.Stdout) == "out-line" && strings.Contains(res.Stderr, "err-line") && res.ExitCode == 0 && res.Reason == "exited", "err=%v exit=%d reason=%s stdout=%q stderr=%q", xerr, res.ExitCode, res.Reason, res.Stdout, res.Stderr)

	res, xerr = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"sh", "-c", "echo boom >&2; exit 7"}, TimeoutMS: 15000})
	a.Check("non-zero exit code propagated", xerr == nil && res.ExitCode == 7 && strings.Contains(res.Stderr, "boom"), "err=%v exit=%d stderr=%q", xerr, res.ExitCode, res.Stderr)

	res, xerr = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"sh", "-c", `echo "$BASE_ENV:$EXTRA"`}, Env: map[string]string{"EXTRA": "42"}, TimeoutMS: 15000})
	a.Check("env merged across create and exec", xerr == nil && strings.TrimSpace(res.Stdout) == "base:42", "err=%v stdout=%q", xerr, res.Stdout)

	res, xerr = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"pwd"}, Cwd: "/tmp", TimeoutMS: 15000})
	a.Check("explicit cwd honored", xerr == nil && strings.TrimSpace(res.Stdout) == "/tmp", "err=%v stdout=%q", xerr, res.Stdout)

	res, xerr = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"pwd"}, TimeoutMS: 15000})
	a.Check("default cwd is /workspace", xerr == nil && strings.TrimSpace(res.Stdout) == "/workspace", "err=%v stdout=%q", xerr, res.Stdout)

	start := time.Now()
	res, xerr = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"sh", "-c", "sleep 30 & exec sleep 30"}, TimeoutMS: 800})
	dur := time.Since(start)
	a.Check("exec timeout kills process group", xerr == nil && res.Reason == "timeout" && dur < 5*time.Second, "err=%v reason=%s dur=%s", xerr, res.Reason, dur.Round(time.Millisecond))

	res, xerr = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"echo", "alive"}, TimeoutMS: 15000})
	a.Check("sandbox usable after timeout", xerr == nil && strings.TrimSpace(res.Stdout) == "alive", "err=%v stdout=%q", xerr, res.Stdout)

	res, xerr = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"python3", "-c", "print('a'*1200000)"}, TimeoutMS: 30000})
	a.Check("exec output truncated at 1MiB", xerr == nil && res.Usage.Truncated && len(res.Stdout) <= (1<<20)+65536, "err=%v truncated=%v len=%d", xerr, res.Usage.Truncated, len(res.Stdout))

	res, xerr = a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"/no/such/binary"}, TimeoutMS: 15000})
	_, _, msg := apiErrorInfo(xerr)
	a.Check("nonexistent command fails", xerr != nil || res.ExitCode != 0, "err=%v exit=%d msg=%s", xerr, res.ExitCode, truncate(msg, 120))
	return nil
}

func scenPTYInteractive(ctx context.Context, a *Agent) error {
	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 300})
	if err != nil {
		return err
	}

	// Wrong token must be rejected before the WebSocket upgrade.
	if _, derr := a.dialExec(ctx, sb.ExecURL, "not-a-valid-token"); derr != nil {
		a.Check("WS exec rejects invalid sandbox token", strings.Contains(derr.Error(), "status=401") || strings.Contains(derr.Error(), "status=403"), "err=%v", derr)
	} else {
		a.Check("WS exec rejects invalid sandbox token", false, "dial unexpectedly succeeded")
	}

	conn, err := a.dialExec(ctx, sb.ExecURL, sb.SandboxToken)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.WriteJSON(map[string]any{
		"cmd": []string{"/bin/sh"}, "cwd": "/workspace", "tty": true,
		"rows": 24, "cols": 80, "timeout_ms": 20000,
	}); err != nil {
		return err
	}
	stream := newWSStream(conn)
	time.Sleep(300 * time.Millisecond)
	if err := stream.send(map[string]any{"type": "stdin", "data": "echo PTY_MARKER_$((40+2))\n"}); err != nil {
		return err
	}
	var acc strings.Builder
	_, ok := stream.wait(8*time.Second, func(f wsFrame, out string) bool {
		return strings.Contains(out, "PTY_MARKER_42")
	}, &acc)
	a.Check("PTY interactive stdin/stdout works", ok, "output=%q", truncate(acc.String(), 160))

	if err := stream.send(map[string]any{"type": "resize", "rows": 40, "cols": 100}); err != nil {
		return err
	}
	if err := stream.send(map[string]any{"type": "stdin", "data": "echo AFTER_RESIZE_$((1+1))\n"}); err != nil {
		return err
	}
	_, ok = stream.wait(8*time.Second, func(f wsFrame, out string) bool {
		return strings.Contains(out, "AFTER_RESIZE_2")
	}, &acc)
	a.Check("PTY resize keeps session alive", ok, "output=%q", truncate(acc.String(), 160))

	if err := stream.send(map[string]any{"type": "stdin", "data": "exit\n"}); err != nil {
		return err
	}
	exitFrame, ok := stream.wait(8*time.Second, func(f wsFrame, out string) bool {
		return f.Type == "exit"
	}, &acc)
	a.Check("PTY shell exits cleanly", ok && exitFrame.ExitCode == 0 && exitFrame.Reason == "exited", "ok=%v frame=%+v", ok, exitFrame)
	conn.Close()

	// Signal handling on a second exec session.
	conn2, err := a.dialExec(ctx, sb.ExecURL, sb.SandboxToken)
	if err != nil {
		return err
	}
	defer conn2.Close()
	if err := conn2.WriteJSON(map[string]any{
		"cmd": []string{"sh", "-c", "sleep 30"}, "tty": false, "timeout_ms": 20000,
	}); err != nil {
		return err
	}
	stream2 := newWSStream(conn2)
	time.Sleep(300 * time.Millisecond)
	if err := stream2.send(map[string]any{"type": "signal", "signal": "SIGKILL"}); err != nil {
		return err
	}
	var acc2 strings.Builder
	sf, ok := stream2.wait(8*time.Second, func(f wsFrame, out string) bool {
		return f.Type == "exit"
	}, &acc2)
	a.Check("WS signal terminates running exec", ok && (sf.Reason == "signaled" || sf.Reason == "killed") && (sf.Signal != 0 || sf.ExitCode != 0), "ok=%v reason=%s signal=%d exit=%d", ok, sf.Reason, sf.Signal, sf.ExitCode)
	return nil
}

func scenResourceLimits(ctx context.Context, a *Agent) error {
	const (
		memoryLimit = 96 << 20
		pidsLimit   = 32
		diskLimit   = 64 << 20
	)
	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{
		TTLSeconds: 300,
		Resources: map[string]any{
			"cpu_milli":    1000,
			"memory_bytes": memoryLimit,
			"pids_limit":   pidsLimit,
			"disk_bytes":   diskLimit,
		},
	})
	if err != nil {
		return err
	}

	oom, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{
		Cmd:       []string{"python3", "-c", "a = bytearray(200 * 1024 * 1024); print('allocated')"},
		TimeoutMS: 20000,
	})
	a.Check("memory limit triggers OOM kill", xerr == nil && oom.Reason == "oom" && oom.Usage.OOMKilled && !strings.Contains(oom.Stdout, "allocated"), "err=%v reason=%s oom_killed=%v stdout=%q", xerr, oom.Reason, oom.Usage.OOMKilled, oom.Stdout)

	start := time.Now()
	to, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"sh", "-c", "sleep 300 & exec sleep 300"}, TimeoutMS: 1500})
	a.Check("exec timeout enforced", xerr == nil && to.Reason == "timeout" && time.Since(start) < 10*time.Second, "err=%v reason=%s dur=%s", xerr, to.Reason, time.Since(start).Round(time.Millisecond))

	pidsScript := `import threading, time
threads = []
try:
    for _ in range(200):
        t = threading.Thread(target=time.sleep, args=(30,), daemon=True)
        t.start()
        threads.append(t)
    print("threads-created", len(threads))
except Exception as exc:
    print("thread-limit-error", type(exc).__name__, str(exc)[:80])
    raise SystemExit(7)
`
	pids, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"python3", "-c", pidsScript}, TimeoutMS: 15000})
	a.Check("pids limit rejects thread bomb", xerr == nil && pids.ExitCode != 0 && strings.Contains(pids.Stdout, "thread-limit-error"), "err=%v exit=%d stdout=%q", xerr, pids.ExitCode, pids.Stdout)

	alive, xerr := a.cli.Exec(ctx, sb, client.ExecOptions{Cmd: []string{"python3", "-c", "print('alive')"}, TimeoutMS: 15000})
	a.Check("sandbox remains usable after limit kills", xerr == nil && alive.ExitCode == 0 && strings.TrimSpace(alive.Stdout) == "alive", "err=%v exit=%d stdout=%q", xerr, alive.ExitCode, alive.Stdout)

	// Cold-path disk quota: requesting more than the template disk (256MiB)
	// forces a cold create, so the requested hard limit is applied.
	const coldDisk = 272 << 20
	cold, err := a.createSandbox(ctx, client.CreateSandboxOptions{
		TTLSeconds: 300,
		Resources:  map[string]any{"cpu_milli": 1000, "memory_bytes": 128 << 20, "pids_limit": 64, "disk_bytes": coldDisk},
	})
	if err != nil {
		return err
	}
	writeScript := func(mib int) string {
		return fmt.Sprintf(`import os
try:
    with open('/workspace/big.bin', 'wb') as f:
        chunk = b'x' * (1 << 20)
        for _ in range(%d):
            f.write(chunk)
        f.flush()
    print('disk-write-ok')
except OSError as e:
    print('disk-full', e.errno)
st = os.statvfs('/workspace')
print('statvfs_total_mib', round(st.f_blocks * st.f_frsize / (1 << 20)))
`, mib)
	}
	coldRes, xerr := a.cli.Exec(ctx, cold, client.ExecOptions{Cmd: []string{"python3", "-c", writeScript(320)}, TimeoutMS: 60000})
	coldMiB := parseStatvfsTotal(coldRes.Stdout)
	a.Check("cold-path disk quota rejects writes beyond requested limit", xerr == nil && strings.Contains(coldRes.Stdout, "disk-full") && coldMiB > 0 && coldMiB <= 272, "err=%v exit=%d effective_mib=%d stdout=%q", xerr, coldRes.ExitCode, coldMiB, truncate(coldRes.Stdout, 160))

	// Warm-path disk quota: a request smaller than the template disk must
	// still be honored when claiming a warm sandbox. Wait until the control
	// plane reports a warm sandbox ready so the claim path is exercised.
	warmReady := a.waitWarmPoolReady(ctx, 10*time.Second)
	a.Note("warm_pool_ready_before_disk_check", warmReady)
	warm, err := a.createSandbox(ctx, client.CreateSandboxOptions{
		TTLSeconds: 300,
		Resources:  map[string]any{"cpu_milli": 1000, "memory_bytes": 128 << 20, "pids_limit": 64, "disk_bytes": diskLimit},
	})
	if err != nil {
		return err
	}
	warmRes, xerr := a.cli.Exec(ctx, warm, client.ExecOptions{Cmd: []string{"python3", "-c", writeScript(80)}, TimeoutMS: 60000})
	warmMiB := parseStatvfsTotal(warmRes.Stdout)
	a.Note("requested_disk_mib", 64)
	a.Note("warm_path_effective_disk_mib", warmMiB)
	a.Check("warm-path claim honors smaller requested disk_bytes", xerr == nil && warmMiB > 0 && warmMiB <= 64, "err=%v effective_mib=%d (requested 64MiB)", xerr, warmMiB)
	a.Check("warm-path claim rejects writes beyond requested disk_bytes", xerr == nil && strings.Contains(warmRes.Stdout, "disk-full"), "err=%v stdout=%q", xerr, truncate(warmRes.Stdout, 160))
	return nil
}

func parseStatvfsTotal(stdout string) int {
	for _, line := range strings.Split(stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "statvfs_total_mib" {
			n, _ := strconv.Atoi(fields[1])
			return n
		}
	}
	return 0
}

// waitWarmPoolReady polls the control-plane metrics until the worker reports a
// ready warm sandbox for the template.
func (a *Agent) waitWarmPoolReady(ctx context.Context, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	prefix := `airlock_warm_pool_ready{template="` + a.cfg.Template + `"}`
	for time.Now().Before(deadline) {
		resp, err := a.raw(ctx, http.MethodGet, "/metrics", a.cfg.APIKey, nil, nil)
		if err == nil && resp.Status == 200 {
			for _, line := range strings.Split(string(resp.Body), "\n") {
				if strings.HasPrefix(line, prefix) {
					fields := strings.Fields(line)
					if len(fields) == 2 && fields[1] != "0" {
						return true
					}
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

func scenTTLExpiry(ctx context.Context, a *Agent) error {
	sb, err := a.createSandbox(ctx, client.CreateSandboxOptions{TTLSeconds: 3})
	if err != nil {
		return err
	}
	a.Check("short-TTL sandbox created ready", sb.State == "ready", "state=%s", sb.State)

	start := time.Now()
	state := ""
	for time.Since(start) < 30*time.Second {
		got, gerr := a.cli.GetSandbox(ctx, sb.ID)
		if gerr == nil {
			state = got.State
			if state == "stopped" || state == "failed" {
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	a.Check("TTL expiry reaps sandbox to stopped", state == "stopped", "state=%s after=%s", state, time.Since(start).Round(time.Millisecond))

	got, gerr := a.cli.GetSandbox(ctx, sb.ID)
	var xerr error
	if gerr == nil {
		_, xerr = a.cli.Exec(ctx, got, client.ExecOptions{Cmd: []string{"echo", "x"}, TimeoutMS: 5000})
	} else {
		xerr = gerr
	}
	a.Check("exec after TTL expiry fails", xerr != nil, "err=%v", xerr)

	events, aerr := a.cli.ListAudit(ctx, sb.ID, "sandbox_destroyed")
	ttlReason := false
	for _, ev := range events {
		if strings.Contains(string(ev.Payload), `"ttl"`) {
			ttlReason = true
		}
	}
	a.Check("audit records TTL destruction", aerr == nil && ttlReason, "err=%v events=%d", aerr, len(events))
	return nil
}
