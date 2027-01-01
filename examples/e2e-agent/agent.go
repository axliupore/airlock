package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/axliupore/airlock/pkg/client"
	"github.com/gorilla/websocket"
)

// Config holds the runtime configuration for the E2E agent.
type Config struct {
	BaseURL      string
	APIKey       string
	ApproverKey  string
	LimitedKey   string
	OtherKey     string
	QuotaKey     string
	ExecQuotaKey string
	Template     string
	MCPBin       string
	CLIBin       string
	OutDir       string
}

// Check is one assertion recorded by a scenario.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// ScenarioResult is the outcome of one scenario.
type ScenarioResult struct {
	Name        string         `json:"name"`
	Category    string         `json:"category"`
	Description string         `json:"description"`
	Status      string         `json:"status"` // passed | failed | skipped
	DurationMS  int64          `json:"duration_ms"`
	Checks      []Check        `json:"checks,omitempty"`
	Error       string         `json:"error,omitempty"`
	Notes       map[string]any `json:"notes,omitempty"`
}

// Scenario is one planned verification task.
type Scenario struct {
	Name        string
	Category    string
	Description string
	Run         func(context.Context, *Agent) error
}

type skipError struct{ reason string }

func (e *skipError) Error() string { return e.reason }

func skipf(format string, args ...any) error {
	return &skipError{reason: fmt.Sprintf(format, args...)}
}

// Agent drives a live Airlock deployment and records what it observes.
type Agent struct {
	cfg       Config
	cli       *client.Client
	approver  *client.Client
	limited   *client.Client
	other     *client.Client
	quota     *client.Client
	execQuota *client.Client
	http      *http.Client
	log       *slog.Logger

	mu       sync.Mutex
	cur      *ScenarioResult
	cleanups []func(context.Context)
	ran      map[string]bool
	statuses map[string]string
}

// NewAgent builds an Agent and its SDK clients.
func NewAgent(cfg Config, logger *slog.Logger) *Agent {
	a := &Agent{
		cfg: cfg,
		cli: client.New(cfg.BaseURL, cfg.APIKey),
		http: &http.Client{
			Timeout: 120 * time.Second,
		},
		log:      logger,
		ran:      map[string]bool{},
		statuses: map[string]string{},
	}
	if cfg.ApproverKey != "" && cfg.ApproverKey != cfg.APIKey {
		a.approver = client.New(cfg.BaseURL, cfg.ApproverKey)
	} else {
		a.approver = a.cli
	}
	if cfg.LimitedKey != "" {
		a.limited = client.New(cfg.BaseURL, cfg.LimitedKey)
	}
	if cfg.OtherKey != "" {
		a.other = client.New(cfg.BaseURL, cfg.OtherKey)
	}
	if cfg.QuotaKey != "" {
		a.quota = client.New(cfg.BaseURL, cfg.QuotaKey)
	}
	if cfg.ExecQuotaKey != "" {
		a.execQuota = client.New(cfg.BaseURL, cfg.ExecQuotaKey)
	}
	return a
}

// Check records one assertion for the active scenario.
func (a *Agent) Check(name string, ok bool, format string, args ...any) bool {
	detail := fmt.Sprintf(format, args...)
	a.mu.Lock()
	if a.cur != nil {
		a.cur.Checks = append(a.cur.Checks, Check{Name: name, Passed: ok, Detail: detail})
	}
	a.mu.Unlock()
	if ok {
		a.log.Info("check_pass", "check", name, "detail", detail)
	} else {
		a.log.Error("check_fail", "check", name, "detail", detail)
	}
	return ok
}

// Note attaches a free-form observation to the active scenario result.
func (a *Agent) Note(key string, value any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cur == nil {
		return
	}
	if a.cur.Notes == nil {
		a.cur.Notes = map[string]any{}
	}
	a.cur.Notes[key] = value
}

func (a *Agent) onCleanup(fn func(context.Context)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanups = append(a.cleanups, fn)
}

func (a *Agent) trackSandbox(c *client.Client, id string) {
	if id == "" {
		return
	}
	a.onCleanup(func(ctx context.Context) {
		if err := c.DeleteSandbox(ctx, id); err != nil {
			var ae *client.APIError
			if !errors.As(err, &ae) || ae.Code != "sandbox_not_found" {
				a.log.Warn("cleanup_sandbox_failed", "sandbox_id", id, "error", err)
			}
		}
	})
}

func (a *Agent) trackSnapshot(id string) {
	a.trackSnapshotWith(a.cli, id)
}

func (a *Agent) trackSnapshotWith(c *client.Client, id string) {
	if id == "" {
		return
	}
	a.onCleanup(func(ctx context.Context) {
		if err := c.DeleteSnapshot(ctx, id, true); err != nil {
			var ae *client.APIError
			if !errors.As(err, &ae) || ae.Code != "snapshot_not_found" {
				a.log.Warn("cleanup_snapshot_failed", "snapshot_id", id, "error", err)
			}
		}
	})
}

// policyDoc fetches the tenant policy as both raw JSON and a mutable map.
func (a *Agent) policyDoc(ctx context.Context, key string) (raw []byte, doc map[string]any, digest string, err error) {
	resp, rerr := a.raw(ctx, http.MethodGet, "/v1/policies", key, nil, nil)
	if rerr != nil {
		return nil, nil, "", rerr
	}
	if resp.Status != 200 {
		return nil, nil, "", fmt.Errorf("get policy: status=%d body=%s", resp.Status, truncate(resp.text(), 160))
	}
	var pr struct {
		Policy map[string]any `json:"policy"`
		Digest string         `json:"digest"`
	}
	if derr := resp.decode(&pr); derr != nil {
		return nil, nil, "", derr
	}
	raw, merr := json.Marshal(pr.Policy)
	if merr != nil {
		return nil, nil, "", merr
	}
	var m map[string]any
	if uerr := json.Unmarshal(raw, &m); uerr != nil {
		return nil, nil, "", uerr
	}
	return raw, m, pr.Digest, nil
}

// withTempPolicy mutates the tenant policy via mutate and returns a restore
// function that puts the original document back. The caller must always call
// restore (typically via defer).
func (a *Agent) withTempPolicy(ctx context.Context, key string, mutate func(doc map[string]any) error) (func(), error) {
	raw, doc, _, err := a.policyDoc(ctx, key)
	if err != nil {
		return nil, err
	}
	if err := mutate(doc); err != nil {
		return nil, err
	}
	putResp, perr := a.raw(ctx, http.MethodPut, "/v1/policies", key, doc, nil)
	if perr != nil || putResp.Status != 200 {
		return nil, fmt.Errorf("put policy: status=%d err=%v body=%s", statusOf(putResp), perr, truncate(putResp.text(), 160))
	}
	restored := false
	restore := func() {
		if restored {
			return
		}
		restored = true
		rctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if r, rerr := a.raw(rctx, http.MethodPut, "/v1/policies", key, json.RawMessage(raw), nil); rerr != nil || r.Status != 200 {
			a.log.Error("restore_policy_failed", "err", rerr, "status", statusOf(r))
		}
	}
	return restore, nil
}

func (a *Agent) cleanupAll() {
	a.mu.Lock()
	fns := a.cleanups
	a.cleanups = nil
	a.mu.Unlock()
	for i := len(fns) - 1; i >= 0; i-- {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		fns[i](ctx)
		cancel()
	}
}

func (a *Agent) runScenario(ctx context.Context, sc Scenario) *ScenarioResult {
	res := &ScenarioResult{Name: sc.Name, Category: sc.Category, Description: sc.Description}
	a.mu.Lock()
	a.cur = res
	a.cleanups = nil
	a.mu.Unlock()

	start := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, 300*time.Second)
	err := sc.Run(runCtx, a)
	cancel()
	a.cleanupAll()
	res.DurationMS = time.Since(start).Milliseconds()

	a.mu.Lock()
	a.cur = nil
	a.mu.Unlock()

	var se *skipError
	switch {
	case errors.As(err, &se):
		res.Status = "skipped"
		res.Error = se.reason
	case err != nil:
		res.Status = "failed"
		res.Error = err.Error()
	default:
		res.Status = "passed"
		for _, c := range res.Checks {
			if !c.Passed {
				res.Status = "failed"
				break
			}
		}
	}
	if res.Status != "skipped" {
		a.ran[sc.Name] = true
	}
	a.statuses[sc.Name] = res.Status
	return res
}

// createSandbox creates a sandbox with the primary key and schedules cleanup.
func (a *Agent) createSandbox(ctx context.Context, opts client.CreateSandboxOptions) (client.Sandbox, error) {
	return a.createSandboxWith(ctx, a.cli, opts)
}

func (a *Agent) createSandboxWith(ctx context.Context, c *client.Client, opts client.CreateSandboxOptions) (client.Sandbox, error) {
	if opts.Template == "" {
		opts.Template = a.cfg.Template
	}
	sb, err := c.CreateSandbox(ctx, opts)
	if err != nil {
		return sb, err
	}
	a.trackSandbox(c, sb.ID)
	return sb, nil
}

// rawResponse is the raw outcome of an HTTP call against the control plane.
type rawResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r *rawResponse) code() string {
	var e struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.Body, &e)
	return e.Code
}

func (r *rawResponse) decode(v any) error { return json.Unmarshal(r.Body, v) }

func (r *rawResponse) text() string { return strings.TrimSpace(string(r.Body)) }

// raw performs a raw control-plane HTTP request so scenarios can assert on
// status codes, error codes, headers and replay semantics the SDK hides.
func (a *Agent) raw(ctx context.Context, method, path, key string, body any, headers map[string]string) (*rawResponse, error) {
	var rd io.Reader
	ct := ""
	if body != nil {
		switch b := body.(type) {
		case []byte:
			rd = bytes.NewReader(b)
			ct = "application/octet-stream"
		case string:
			rd = strings.NewReader(b)
			ct = "text/plain"
		default:
			rawBody, err := json.Marshal(b)
			if err != nil {
				return nil, err
			}
			rd = bytes.NewReader(rawBody)
			ct = "application/json"
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.cfg.BaseURL, "/")+path, rd)
	if err != nil {
		return nil, err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rawBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &rawResponse{Status: resp.StatusCode, Header: resp.Header, Body: rawBody}, nil
}

func statusOf(r *rawResponse) int {
	if r == nil {
		return 0
	}
	return r.Status
}

// apiErrorInfo normalises SDK and WS errors into status/code/message.
func apiErrorInfo(err error) (status int, code, message string) {
	if err == nil {
		return 0, "", ""
	}
	var ae *client.APIError
	if errors.As(err, &ae) {
		return ae.Status, ae.Code, ae.Message
	}
	var ar *client.ApprovalRequiredError
	if errors.As(err, &ar) {
		return 0, "approval_required", ar.Message
	}
	return 0, "", err.Error()
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "...(truncated)"
}

// --- small JSON navigation helpers ---

func mget(v any, path ...string) any {
	cur := v
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[p]
	}
	return cur
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// --- raw WebSocket exec helpers (PTY, stdin, resize, signal) ---

type wsFrame struct {
	Type       string            `json:"type"`
	Data       string            `json:"data"`
	Reason     string            `json:"reason"`
	ExitCode   int               `json:"exit_code"`
	Signal     int               `json:"signal"`
	Code       string            `json:"code"`
	Message    string            `json:"message"`
	ApprovalID string            `json:"approval_id"`
	Usage      *client.ExecUsage `json:"usage"`
}

func (a *Agent) dialExec(ctx context.Context, execURL, token string) (*websocket.Conn, error) {
	wsURL := execURL
	switch {
	case strings.HasPrefix(wsURL, "http://"):
		wsURL = "ws://" + strings.TrimPrefix(wsURL, "http://")
	case strings.HasPrefix(wsURL, "https://"):
		wsURL = "wss://" + strings.TrimPrefix(wsURL, "https://")
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+token)
	dialer := *websocket.DefaultDialer
	dialer.HandshakeTimeout = 10 * time.Second
	conn, resp, err := dialer.DialContext(ctx, wsURL, hdr)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return nil, fmt.Errorf("ws dial status=%d: %w", status, err)
	}
	return conn, nil
}

type wsStream struct {
	conn    *websocket.Conn
	frames  chan wsFrame
	readErr chan error
}

func newWSStream(conn *websocket.Conn) *wsStream {
	s := &wsStream{
		conn:    conn,
		frames:  make(chan wsFrame, 256),
		readErr: make(chan error, 1),
	}
	go func() {
		for {
			var f wsFrame
			if err := conn.ReadJSON(&f); err != nil {
				s.readErr <- err
				return
			}
			s.frames <- f
		}
	}()
	return s
}

// wait reads frames until match returns true or the timeout elapses.
func (s *wsStream) wait(timeout time.Duration, match func(wsFrame, string) bool, acc *strings.Builder) (wsFrame, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case f := <-s.frames:
			if f.Type == "stdout" || f.Type == "stderr" {
				acc.WriteString(f.Data)
			}
			if match(f, acc.String()) {
				return f, true
			}
		case err := <-s.readErr:
			return wsFrame{Type: "read_error", Message: err.Error()}, false
		case <-timer.C:
			return wsFrame{}, false
		}
	}
}

func (s *wsStream) send(v any) error { return s.conn.WriteJSON(v) }
