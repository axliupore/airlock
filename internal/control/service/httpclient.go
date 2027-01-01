package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/axliupore/airlock/internal/control/execsvc"
	"github.com/axliupore/airlock/internal/obs"
)

// HTTPWorkerClient calls the worker's /internal/sandboxes endpoints with a
// short-lived CP-signed internal token.
type HTTPWorkerClient struct {
	Client *http.Client
}

// NewHTTPWorkerClient returns a client with sane timeouts.
func NewHTTPWorkerClient() *HTTPWorkerClient {
	return &HTTPWorkerClient{Client: &http.Client{
		Timeout: 20 * time.Second,
		// CP->worker RPCs must never follow redirects (SSRF / token leak).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type httpErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (c *HTTPWorkerClient) do(ctx context.Context, method, endpoint, token, path string, body any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(endpoint, "/")+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	obs.InjectTraceparent(ctx, req.Header)
	client := c.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if method == http.MethodDelete && resp.StatusCode == http.StatusNotFound {
		return nil // idempotent delete: missing sandbox counts as destroyed
	}
	var eb httpErrorBody
	_ = json.Unmarshal(raw, &eb)
	msg := eb.Message
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}
	code := eb.Code
	if code == "" {
		code = fmt.Sprintf("http_%d", resp.StatusCode)
	}
	return fmt.Errorf("worker %s %s: status %d: %s: %s", method, path, resp.StatusCode, code, msg)
}

func (c *HTTPWorkerClient) CreateSandbox(ctx context.Context, endpoint, internalToken string, req execsvc.WorkerCreateRequest) error {
	return c.do(ctx, http.MethodPost, endpoint, internalToken, "/internal/sandboxes", req)
}

func (c *HTTPWorkerClient) DeleteSandbox(ctx context.Context, endpoint, internalToken, sandboxID string, epoch int64) error {
	path := "/internal/sandboxes/" + url.PathEscape(sandboxID) + "?epoch=" + strconv.FormatInt(epoch, 10)
	return c.do(ctx, http.MethodDelete, endpoint, internalToken, path, nil)
}

// doWithResponse performs a JSON request and decodes a 2xx body into out.
func (c *HTTPWorkerClient) doWithResponse(ctx context.Context, method, endpoint, token, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(endpoint, "/")+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	obs.InjectTraceparent(ctx, req.Header)
	client := c.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return workerHTTPError(resp.StatusCode, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("worker %s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

// OpenPort asks the worker to bind 127.0.0.1:<ephemeral> forwarding into the
// sandbox (POST /internal/sandboxes/{id}/ports).
func (c *HTTPWorkerClient) OpenPort(ctx context.Context, endpoint, internalToken, sandboxID string, req execsvc.PortOpenRequest) (execsvc.PortOpenResponse, error) {
	var out execsvc.PortOpenResponse
	err := c.doWithResponse(ctx, http.MethodPost, endpoint, internalToken,
		"/internal/sandboxes/"+url.PathEscape(sandboxID)+"/ports", req, &out)
	return out, err
}

// ClosePort stops one host-side forwarding (DELETE /internal/sandboxes/{id}/ports/{hostPort}).
func (c *HTTPWorkerClient) ClosePort(ctx context.Context, endpoint, internalToken, sandboxID string, hostPort int) error {
	path := "/internal/sandboxes/" + url.PathEscape(sandboxID) + "/ports/" + strconv.Itoa(hostPort)
	return c.do(ctx, http.MethodDelete, endpoint, internalToken, path, nil)
}

func (c *HTTPWorkerClient) streamClient() *http.Client {
	hc := &http.Client{
		Timeout:       5 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if c.Client != nil && c.Client.Transport != nil {
		hc.Transport = c.Client.Transport
	}
	return hc
}

func workerHTTPError(status int, raw []byte) error {
	var eb httpErrorBody
	_ = json.Unmarshal(raw, &eb)
	msg := eb.Message
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}
	code := eb.Code
	if code == "" {
		code = fmt.Sprintf("http_%d", status)
	}
	return fmt.Errorf("worker status %d: %s: %s", status, code, msg)
}

// SnapshotSandbox calls POST /internal/sandboxes/{id}/snapshot and returns the
// snapshot tar.zstd stream plus the worker-computed digest header.
func (c *HTTPWorkerClient) SnapshotSandbox(ctx context.Context, endpoint, internalToken, sandboxID string) (string, io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(endpoint, "/")+"/internal/sandboxes/"+url.PathEscape(sandboxID)+"/snapshot", nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Authorization", "Bearer "+internalToken)
	resp, err := c.streamClient().Do(req)
	if err != nil {
		return "", nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		return "", nil, workerHTTPError(resp.StatusCode, raw)
	}
	return resp.Header.Get(execsvc.HeaderSnapshotDigest), resp.Body, nil
}

func (c *HTTPWorkerClient) HasSnapshotLayer(ctx context.Context, endpoint, internalToken, digest string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, strings.TrimRight(endpoint, "/")+"/internal/snapshot-layers/"+url.PathEscape(digest), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+internalToken)
	resp, err := c.streamClient().Do(req)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("worker HEAD layer %s: status %d", digest, resp.StatusCode)
	}
}

func (c *HTTPWorkerClient) PutSnapshotLayer(ctx context.Context, endpoint, internalToken, digest string, r io.Reader) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(endpoint, "/")+"/internal/snapshot-layers/"+url.PathEscape(digest), r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+internalToken)
	req.Header.Set("Content-Type", "application/zstd")
	resp, err := c.streamClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return workerHTTPError(resp.StatusCode, raw)
	}
	return nil
}

func (c *HTTPWorkerClient) DeleteSnapshotLayer(ctx context.Context, endpoint, internalToken, digest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, strings.TrimRight(endpoint, "/")+"/internal/snapshot-layers/"+url.PathEscape(digest), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+internalToken)
	resp, err := c.streamClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	return workerHTTPError(resp.StatusCode, raw)
}
