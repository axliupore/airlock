// Package client is a thin Go SDK for the Airlock control plane, worker WS
// exec and sandbox file APIs. It is used by the MCP server, demo agent and
// demo scripts.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// APIError is a structured Airlock HTTP error.
type APIError struct {
	Status  int            `json:"-"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("airlock API %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("airlock API %d: %s", e.Status, e.Message)
}

// ApprovalRequiredError is returned by Exec when the guardrail requires an
// out-of-band approval. It deliberately does not expose approval decisions.
type ApprovalRequiredError struct {
	ApprovalID string
	Message    string
	Code       string
}

func (e *ApprovalRequiredError) Error() string {
	return fmt.Sprintf("approval_required: approval_id=%s: %s", e.ApprovalID, e.Message)
}

// IsApprovalRequired reports whether err is an ApprovalRequiredError.
func IsApprovalRequired(err error) (*ApprovalRequiredError, bool) {
	var ae *ApprovalRequiredError
	if errors.As(err, &ae) {
		return ae, true
	}
	return nil, false
}

// Client talks to an Airlock control plane using an API key.
type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
}

// New constructs a Client. baseURL defaults to http://127.0.0.1:8080.
func New(baseURL, apiKey string) *Client {
	baseURL = strings.TrimRight(baseURL, "/")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:8080"
	}
	return &Client{BaseURL: baseURL, APIKey: apiKey, HTTP: &http.Client{Timeout: 60 * time.Second}}
}

// Sandbox is the create/get/list view of a sandbox.
type Sandbox struct {
	ID           string          `json:"id"`
	State        string          `json:"state"`
	ExecURL      string          `json:"exec_url,omitempty"`
	SandboxToken string          `json:"sandbox_token,omitempty"`
	ExpiresAt    time.Time       `json:"expires_at,omitempty"`
	WorkerID     string          `json:"worker_id,omitempty"`
	Template     string          `json:"template,omitempty"`
	TenantID     string          `json:"tenant_id,omitempty"`
	Tier         string          `json:"tier,omitempty"`
	Epoch        int64           `json:"epoch,omitempty"`
	ExitReason   string          `json:"exit_reason,omitempty"`
	Usage        json.RawMessage `json:"usage,omitempty"`
	Raw          json.RawMessage `json:"-"`
}

// CreateSandboxOptions configures sandbox creation.
type CreateSandboxOptions struct {
	Template   string            `json:"template"`
	TTLSeconds int64             `json:"ttl_seconds,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	Workdir    string            `json:"workdir,omitempty"`
	Tier       string            `json:"tier,omitempty"`
	Resources  map[string]any    `json:"resources,omitempty"`
	Network    map[string]any    `json:"network,omitempty"`
	// IdempotencyKey, when set, is sent as the Idempotency-Key header so a
	// retried create is deduplicated by the control plane (24h window).
	IdempotencyKey string `json:"-"`
}

func (c *Client) do(ctx context.Context, method, path, contentType string, body []byte, out any) error {
	return c.doWithHeaders(ctx, method, path, contentType, body, nil, out)
}

func (c *Client) doWithHeaders(ctx context.Context, method, path, contentType string, body []byte, headers map[string]string, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rd)
	if err != nil {
		return err
	}
	if body != nil && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp.StatusCode, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode %s %s response: %w", method, path, err)
		}
	}
	return nil
}

func parseAPIError(status int, raw []byte) error {
	var ae APIError
	if json.Unmarshal(raw, &ae) == nil && (ae.Code != "" || ae.Message != "") {
		ae.Status = status
		return &ae
	}
	msg := strings.TrimSpace(string(raw))
	if msg == "" {
		msg = http.StatusText(status)
	}
	return &APIError{Status: status, Message: msg}
}

// CreateSandbox calls POST /v1/sandboxes.
func (c *Client) CreateSandbox(ctx context.Context, opts CreateSandboxOptions) (Sandbox, error) {
	b, _ := json.Marshal(opts)
	var sb Sandbox
	var headers map[string]string
	if opts.IdempotencyKey != "" {
		headers = map[string]string{"Idempotency-Key": opts.IdempotencyKey}
	}
	if err := c.doWithHeaders(ctx, http.MethodPost, "/v1/sandboxes", "application/json", b, headers, &sb); err != nil {
		return Sandbox{}, err
	}
	return sb, nil
}

// GetSandbox calls GET /v1/sandboxes/{id}.
func (c *Client) GetSandbox(ctx context.Context, id string) (Sandbox, error) {
	var sb Sandbox
	if err := c.do(ctx, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(id), "", nil, &sb); err != nil {
		return Sandbox{}, err
	}
	return sb, nil
}

// ListSandboxes calls GET /v1/sandboxes.
func (c *Client) ListSandboxes(ctx context.Context) ([]Sandbox, error) {
	var resp struct {
		Sandboxes []Sandbox `json:"sandboxes"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/sandboxes", "", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Sandboxes, nil
}

// DeleteSandbox calls DELETE /v1/sandboxes/{id}.
func (c *Client) DeleteSandbox(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/sandboxes/"+url.PathEscape(id), "", nil, nil)
}

// RenewToken calls POST /v1/sandboxes/{id}/token.
func (c *Client) RenewToken(ctx context.Context, id string) (Sandbox, error) {
	var tr struct {
		SandboxToken string    `json:"sandbox_token"`
		ExpiresAt    time.Time `json:"expires_at"`
		ExecURL      string    `json:"exec_url"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+"/token", "", nil, &tr); err != nil {
		return Sandbox{}, err
	}
	return Sandbox{ID: id, SandboxToken: tr.SandboxToken, ExpiresAt: tr.ExpiresAt, ExecURL: tr.ExecURL}, nil
}

// ExecOptions configures a non-interactive WS exec.
type ExecOptions struct {
	Cmd       []string          `json:"cmd"`
	Cwd       string            `json:"cwd,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	TTY       bool              `json:"tty,omitempty"`
	Rows      uint16            `json:"rows,omitempty"`
	Cols      uint16            `json:"cols,omitempty"`
	TimeoutMS int64             `json:"timeout_ms,omitempty"`
}

// ExecUsage mirrors the WS exit usage object.
type ExecUsage struct {
	CPUUsec     int64 `json:"cpu_usec"`
	MaxrssBytes int64 `json:"maxrss_bytes"`
	OOMKilled   bool  `json:"oom_killed"`
	Truncated   bool  `json:"truncated"`
}

// ExecResult is the collected outcome of a WS exec.
type ExecResult struct {
	Stdout   string
	Stderr   string
	Reason   string
	ExitCode int
	Signal   int
	Usage    ExecUsage
}

type wsServerFrame struct {
	Type       string     `json:"type"`
	Data       string     `json:"data"`
	Reason     string     `json:"reason"`
	ExitCode   int        `json:"exit_code"`
	Signal     int        `json:"signal"`
	Usage      *ExecUsage `json:"usage"`
	Code       string     `json:"code"`
	Message    string     `json:"message"`
	ApprovalID string     `json:"approval_id"`
}

// Exec connects to the sandbox's exec_url over WebSocket, runs one command
// and collects stdout/stderr until exit. A guardrail require_approval result
// is returned as *ApprovalRequiredError.
func (c *Client) Exec(ctx context.Context, sb Sandbox, opts ExecOptions) (ExecResult, error) {
	if sb.ExecURL == "" {
		return ExecResult{}, errors.New("sandbox has no exec_url")
	}
	wsURL := sb.ExecURL
	if strings.HasPrefix(wsURL, "http://") {
		wsURL = "ws://" + strings.TrimPrefix(wsURL, "http://")
	} else if strings.HasPrefix(wsURL, "https://") {
		wsURL = "wss://" + strings.TrimPrefix(wsURL, "https://")
	}
	hdr := http.Header{}
	if sb.SandboxToken != "" {
		hdr.Set("Authorization", "Bearer "+sb.SandboxToken)
	}
	dialer := *websocket.DefaultDialer
	dialer.HandshakeTimeout = 10 * time.Second
	conn, resp, err := dialer.DialContext(ctx, wsURL, hdr)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return ExecResult{}, fmt.Errorf("ws dial (status %d): %w", status, err)
	}
	defer conn.Close()
	// Cancel pending reads when ctx ends.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	if err := conn.WriteJSON(map[string]any{
		"cmd": opts.Cmd, "cwd": opts.Cwd, "env": opts.Env, "tty": opts.TTY,
		"rows": opts.Rows, "cols": opts.Cols, "timeout_ms": opts.TimeoutMS,
	}); err != nil {
		return ExecResult{}, fmt.Errorf("ws send cmd: %w", err)
	}
	var res ExecResult
	var out, errb strings.Builder
	for {
		_ = conn.SetReadDeadline(time.Now().Add(120 * time.Second))
		var f wsServerFrame
		if err := conn.ReadJSON(&f); err != nil {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			return res, fmt.Errorf("ws read: %w", err)
		}
		switch f.Type {
		case "stdout":
			out.WriteString(f.Data)
		case "stderr":
			errb.WriteString(f.Data)
		case "error":
			res.Stdout, res.Stderr = out.String(), errb.String()
			if f.Code == "approval_required" {
				return res, &ApprovalRequiredError{ApprovalID: f.ApprovalID, Message: f.Message, Code: f.Code}
			}
			return res, &APIError{Code: f.Code, Message: f.Message}
		case "exit":
			res.Stdout, res.Stderr = out.String(), errb.String()
			res.Reason = f.Reason
			res.ExitCode = f.ExitCode
			res.Signal = f.Signal
			if f.Usage != nil {
				res.Usage = *f.Usage
			}
			return res, nil
		}
	}
}

// FileInfo is one directory entry returned by ListFiles.
type FileInfo struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	Mode  string `json:"mode"`
	IsDir bool   `json:"is_dir"`
}

// WriteFile calls PUT /v1/sandboxes/{id}/files?path=... with raw bytes.
func (c *Client) WriteFile(ctx context.Context, id, path string, data []byte, mode string) error {
	u := c.BaseURL + "/v1/sandboxes/" + url.PathEscape(id) + "/files?path=" + url.QueryEscape(path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if mode != "" {
		req.Header.Set("X-File-Mode", mode)
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp.StatusCode, raw)
	}
	return nil
}

// ReadFile calls GET /v1/sandboxes/{id}/files?path=...
func (c *Client) ReadFile(ctx context.Context, id, path string) ([]byte, error) {
	u := c.BaseURL + "/v1/sandboxes/" + url.PathEscape(id) + "/files?path=" + url.QueryEscape(path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAPIError(resp.StatusCode, raw)
	}
	return raw, nil
}

// ListFiles calls GET /v1/sandboxes/{id}/files?list=1&path=...
func (c *Client) ListFiles(ctx context.Context, id, path string) ([]FileInfo, error) {
	q := url.Values{}
	q.Set("list", "1")
	q.Set("path", path)
	var resp struct {
		Entries []FileInfo `json:"entries"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(id)+"/files?"+q.Encode(), "", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Entries, nil
}

// Snapshot is the snapshot metadata returned by the control plane.
type Snapshot struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id,omitempty"`
	SandboxID string    `json:"sandbox_id,omitempty"`
	Name      string    `json:"name,omitempty"`
	SizeBytes int64     `json:"size_bytes,omitempty"`
	State     string    `json:"state,omitempty"`
	Refcount  int       `json:"refcount,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// CreateSnapshot calls POST /v1/sandboxes/{id}/snapshot.
func (c *Client) CreateSnapshot(ctx context.Context, sandboxID, name string) (Snapshot, error) {
	b, _ := json.Marshal(map[string]any{"name": name})
	var resp struct {
		SnapshotID string   `json:"snapshot_id"`
		Snapshot   Snapshot `json:"snapshot"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(sandboxID)+"/snapshot", "application/json", b, &resp); err != nil {
		return Snapshot{}, err
	}
	snap := resp.Snapshot
	if snap.ID == "" {
		snap.ID = resp.SnapshotID
	}
	return snap, nil
}

// ForkSnapshot calls POST /v1/snapshots/{id}/fork.
func (c *Client) ForkSnapshot(ctx context.Context, snapshotID string, count int) ([]Sandbox, error) {
	if count <= 0 {
		count = 1
	}
	b, _ := json.Marshal(map[string]any{"count": count})
	var out []Sandbox
	if err := c.do(ctx, http.MethodPost, "/v1/snapshots/"+url.PathEscape(snapshotID)+"/fork", "application/json", b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListSnapshots calls GET /v1/snapshots.
func (c *Client) ListSnapshots(ctx context.Context) ([]Snapshot, error) {
	var out struct {
		Snapshots []Snapshot `json:"snapshots"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/snapshots", "", nil, &out); err != nil {
		return nil, err
	}
	return out.Snapshots, nil
}

// DeleteSnapshot calls DELETE /v1/snapshots/{id}.
func (c *Client) DeleteSnapshot(ctx context.Context, snapshotID string, force bool) error {
	u := "/v1/snapshots/" + url.PathEscape(snapshotID)
	if force {
		u += "?force=true"
	}
	return c.do(ctx, http.MethodDelete, u, "", nil, nil)
}

// Approval is the API view of an approval request.
type Approval struct {
	ID          string          `json:"id"`
	SandboxID   string          `json:"sandbox_id,omitempty"`
	RequestedBy string          `json:"requested_by"`
	CmdHash     string          `json:"cmd_hash,omitempty"`
	Request     json.RawMessage `json:"request,omitempty"`
	Status      string          `json:"status"`
	DecidedBy   string          `json:"decided_by,omitempty"`
	Note        string          `json:"note,omitempty"`
	ExpiresAt   *time.Time      `json:"expires_at,omitempty"`
	CreatedAt   time.Time       `json:"created_at,omitempty"`
}

// ListApprovals calls GET /v1/approvals (requires approval:write scope).
func (c *Client) ListApprovals(ctx context.Context, status string) ([]Approval, error) {
	path := "/v1/approvals"
	if status != "" {
		path += "?status=" + url.QueryEscape(status)
	}
	var out struct {
		Approvals []Approval `json:"approvals"`
	}
	if err := c.do(ctx, http.MethodGet, path, "", nil, &out); err != nil {
		return nil, err
	}
	return out.Approvals, nil
}

// DecideApproval calls POST /v1/approvals/{id}/decide. It is intentionally NOT
// exposed as an MCP tool; operators use the CLI or REST API directly.
func (c *Client) DecideApproval(ctx context.Context, id string, approve bool, note string) (Approval, error) {
	b, _ := json.Marshal(map[string]any{"approve": approve, "note": note})
	var out Approval
	path := "/v1/approvals/" + url.PathEscape(id) + "/decide"
	if err := c.do(ctx, http.MethodPost, path, "application/json", b, &out); err != nil {
		return Approval{}, err
	}
	return out, nil
}

// AuditEvent is one audit_events row.
type AuditEvent struct {
	ID        int64           `json:"id"`
	TenantID  string          `json:"tenant_id,omitempty"`
	SandboxID string          `json:"sandbox_id,omitempty"`
	Kind      string          `json:"kind"`
	Actor     string          `json:"actor,omitempty"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

// ListAudit calls GET /v1/audit (requires audit:read scope).
func (c *Client) ListAudit(ctx context.Context, sandboxID, kind string) ([]AuditEvent, error) {
	q := url.Values{}
	if sandboxID != "" {
		q.Set("sandbox_id", sandboxID)
	}
	if kind != "" {
		q.Set("kind", kind)
	}
	q.Set("limit", "500")
	var all []AuditEvent
	var sinceID int64
	for {
		if sinceID > 0 {
			q.Set("since_id", strconv.FormatInt(sinceID, 10))
		}
		var out struct {
			Events      []AuditEvent `json:"events"`
			NextSinceID int64        `json:"next_since_id"`
		}
		if err := c.do(ctx, http.MethodGet, "/v1/audit?"+q.Encode(), "", nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Events...)
		if len(out.Events) < 500 || out.NextSinceID <= sinceID {
			break
		}
		sinceID = out.NextSinceID
	}
	return all, nil
}
