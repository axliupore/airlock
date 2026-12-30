package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateIP(t *testing.T) {
	cases := []struct {
		ip     string
		ok     bool
		reason string
	}{
		{"93.184.216.34", true, ""},
		{"1.1.1.1", true, ""},
		{"2606:4700:4700::1111", true, ""},
		{"169.254.169.254", false, ReasonMetadataIP},
		{"::ffff:169.254.169.254", false, ReasonMetadataIP},
		{"127.0.0.1", false, ReasonPrivateIP},
		{"::1", false, ReasonPrivateIP},
		{"10.0.0.1", false, ReasonPrivateIP},
		{"172.16.5.4", false, ReasonPrivateIP},
		{"192.168.1.1", false, ReasonPrivateIP},
		{"169.254.1.1", false, ReasonPrivateIP},
		{"100.64.0.1", false, ReasonPrivateIP},
		{"0.0.0.0", false, ReasonPrivateIP},
		{"0.1.2.3", false, ReasonPrivateIP},
		{"224.0.0.1", false, ReasonPrivateIP},
		{"240.0.0.1", false, ReasonPrivateIP},
		{"255.255.255.255", false, ReasonPrivateIP},
		{"192.0.2.10", false, ReasonPrivateIP},
		{"198.51.100.10", false, ReasonPrivateIP},
		{"203.0.113.10", false, ReasonPrivateIP},
		{"198.18.0.1", false, ReasonPrivateIP},
		{"::", false, ReasonPrivateIP},
		{"fc00::1", false, ReasonPrivateIP},
		{"fd12::1", false, ReasonPrivateIP},
		{"fe80::1", false, ReasonPrivateIP},
		{"ff02::1", false, ReasonPrivateIP},
		{"::ffff:127.0.0.1", false, ReasonPrivateIP},
		{"::ffff:10.0.0.1", false, ReasonPrivateIP},
		{"64:ff9b::7f00:1", false, ReasonPrivateIP},
		{"2001:db8::1", false, ReasonPrivateIP},
	}
	for _, tc := range cases {
		ip := net.ParseIP(tc.ip)
		if ip == nil {
			t.Fatalf("bad test ip %q", tc.ip)
		}
		reason, ok := ValidateIP(ip)
		if ok != tc.ok || reason != tc.reason {
			t.Errorf("ValidateIP(%s) = (%q,%v), want (%q,%v)", tc.ip, reason, ok, tc.reason, tc.ok)
		}
	}
}

func TestHostAllowed(t *testing.T) {
	allow := []string{"pypi.org", "files.pythonhosted.org", "*.example.com"}
	yes := []string{"pypi.org", "PYPI.ORG", "pypi.org.", "files.pypi.org", "a.b.pypi.org", "x.example.com"}
	no := []string{"evilpypi.org", "pypi.org.evil.com", "example.com", "notpypi.org", "", "..pypi.org"}
	for _, h := range yes {
		if !HostAllowed(h, allow) {
			t.Errorf("HostAllowed(%q) = false, want true", h)
		}
	}
	for _, h := range no {
		if HostAllowed(h, allow) {
			t.Errorf("HostAllowed(%q) = true, want false", h)
		}
	}
}

func TestServeReturnsOnContextCancellation(t *testing.T) {
	p, err := NewProxy(Config{
		AllowedClientCIDRs: []string{"127.0.0.0/8"},
		DevAllowLoopback:   true,
		Resolver:           StaticResolver{Policy: Policy{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Serve(ctx, ln) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		_ = p.Close()
		t.Fatal("Serve did not return after context cancellation")
	}
}

type proxyHarness struct {
	proxy    *Proxy
	addr     string
	rep      *MemoryReporter
	requests *atomic.Int64
	lastAddr *atomic.Value
	backend  string
	lookup   func(ctx context.Context, host string) ([]net.IP, error)
}

func startHarness(t *testing.T, mutate func(*Config), policy Policy) *proxyHarness {
	t.Helper()
	h := &proxyHarness{
		rep: NewMemoryReporter(), requests: &atomic.Int64{}, lastAddr: &atomic.Value{},
	}
	lookup := func(ctx context.Context, host string) ([]net.IP, error) {
		if h.lookup != nil {
			return h.lookup(ctx, host)
		}
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	cfg := Config{
		AllowedClientCIDRs: []string{"127.0.0.0/8"},
		DevAllowLoopback:   true,
		Resolver:           StaticResolver{Policy: policy},
		LookupIP:           lookup,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h.requests.Add(1)
			h.lastAddr.Store(addr)
			if h.backend == "" {
				return nil, errors.New("no backend configured")
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", h.backend)
		},
		Reporter:    h.rep,
		DialTimeout: 2 * time.Second,
		IdleTimeout: 5 * time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := NewProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = p.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = p.Close()
	})
	h.proxy = p
	h.addr = ln.Addr().String()
	return h
}

func (h *proxyHarness) httpClient(t *testing.T) *http.Client {
	t.Helper()
	u, _ := url.Parse("http://" + h.addr)
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
}

func waitEvent(t *testing.T, rep *MemoryReporter, n int) []Event {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		ev := rep.Events()
		if len(ev) >= n {
			return ev
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected >=%d events, got %d: %+v", n, len(ev), ev)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProxyPlainHTTPAllowlistPinnedIPAndDenies(t *testing.T) {
	policy := Policy{SandboxID: "sb1", TenantID: "t1", AllowHosts: []string{"allowed.test"}, AllowedPorts: []int{80, 443}}
	h := startHarness(t, nil, policy)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxy-ok:"+r.Host+r.URL.Path)
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	h.backend = bu.Host

	client := h.httpClient(t)
	resp, err := client.Get("http://allowed.test/hello")
	if err != nil {
		t.Fatalf("allowed GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "proxy-ok") || !strings.Contains(string(body), "/hello") {
		t.Fatalf("allowed response status=%d body=%q", resp.StatusCode, body)
	}
	if got := h.lastAddr.Load(); got != "93.184.216.34:80" {
		t.Errorf("dialed addr=%v, want pinned 93.184.216.34:80", got)
	}
	ev := waitEvent(t, h.rep, 1)
	last := ev[len(ev)-1]
	if !last.Allowed || last.Host != "allowed.test" || last.Port != 80 || last.BytesUp <= 0 || last.BytesDown <= 0 || last.SandboxID != "sb1" || last.TenantID != "t1" {
		t.Errorf("event mismatch: %+v", last)
	}

	// Denials (status 403 + reason in X-Airlock-Reason and body).
	denies := []struct {
		url    string
		reason string
	}{
		{"http://169.254.169.254/latest/meta-data/", ReasonMetadataIP},
		{"http://127.0.0.1/", ReasonPrivateIP},
		{"http://[::1]/", ReasonPrivateIP},
		{"http://10.0.0.1/", ReasonPrivateIP},
		{"http://not-allowed.test/", ReasonNotAllowlisted},
		{"http://allowed.test:22/", ReasonPortNotAllowed},
	}
	for _, d := range denies {
		req, _ := http.NewRequest(http.MethodGet, d.url, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", d.url, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 403 || resp.Header.Get("X-Airlock-Reason") != d.reason || !strings.Contains(string(b), d.reason) {
			t.Errorf("%s: status=%d reasonHdr=%q body=%q, want 403 %q", d.url, resp.StatusCode, resp.Header.Get("X-Airlock-Reason"), b, d.reason)
		}
		if h.rep.Denied(d.reason) == 0 {
			t.Errorf("%s: denied event for %s not reported", d.url, d.reason)
		}
	}
}

func TestProxyDNSRebindingAndNoDial(t *testing.T) {
	policy := Policy{SandboxID: "sb1", TenantID: "t1", AllowHosts: []string{"allowed.test"}, AllowedPorts: []int{80, 443}}
	h := startHarness(t, nil, policy)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	h.backend = bu.Host
	client := h.httpClient(t)

	h.lookup = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("127.0.0.1")}, nil
	}
	resp, err := client.Get("http://allowed.test/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || resp.Header.Get("X-Airlock-Reason") != ReasonPrivateIP {
		t.Fatalf("mixed public/private rebinding: status=%d reason=%q body=%q", resp.StatusCode, resp.Header.Get("X-Airlock-Reason"), b)
	}
	if h.requests.Load() != 0 {
		t.Errorf("dialer called %d times, want 0 for rebinding to private IP", h.requests.Load())
	}
	if h.rep.Denied(ReasonPrivateIP) == 0 {
		t.Error("missing private_ip denied event")
	}
	// Single private A record.
	h.lookup = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("::1")}, nil
	}
	resp, err = client.Get("http://allowed.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || resp.Header.Get("X-Airlock-Reason") != ReasonPrivateIP {
		t.Fatalf("single private A: status=%d reason=%q", resp.StatusCode, resp.Header.Get("X-Airlock-Reason"))
	}
}

func TestProxyConnectTunnelAndQuota(t *testing.T) {
	// Local TCP echo backend.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	policy := Policy{SandboxID: "sbq", TenantID: "tq", AllowHosts: []string{"tunnel.test"}, AllowedPorts: []int{443}, MaxBytes: 4}
	h := startHarness(t, nil, policy)
	h.backend = echo.Addr().String()

	conn, err := net.DialTimeout("tcp", h.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "CONNECT tunnel.test:443 HTTP/1.1\r\nHost: tunnel.test:443\r\n\r\n")
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("CONNECT response line=%q err=%v", line, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("tunnel echo=%q err=%v", buf, err)
	}
	_ = conn.Close()
	ev := waitEvent(t, h.rep, 1)
	last := ev[len(ev)-1]
	if !last.Allowed || last.Method != http.MethodConnect || last.BytesUp < 4 || last.BytesDown < 4 {
		t.Errorf("connect event=%+v", last)
	}
	// Quota (4 bytes) is now exceeded -> next request denied 429 quota_exceeded.
	client := h.httpClient(t)
	resp, err := client.Get("http://tunnel.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 429 || resp.Header.Get("X-Airlock-Reason") != ReasonQuotaExceeded {
		t.Fatalf("quota denied status=%d reason=%q", resp.StatusCode, resp.Header.Get("X-Airlock-Reason"))
	}

	// Negative MaxBytes means already exhausted -> 429 even on first request.
	h2 := startHarness(t, nil, Policy{SandboxID: "sb0", AllowHosts: []string{"tunnel.test"}, AllowedPorts: []int{80}, MaxBytes: -1})
	resp, err = h2.httpClient(t).Get("http://tunnel.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 429 || resp.Header.Get("X-Airlock-Reason") != ReasonQuotaExceeded {
		t.Fatalf("exhausted policy status=%d reason=%q", resp.StatusCode, resp.Header.Get("X-Airlock-Reason"))
	}
	if h2.requests.Load() != 0 {
		t.Errorf("dialer called on exhausted quota")
	}
}

func TestProxyClientCIDRAndConnectError(t *testing.T) {
	// Loopback client not allowed when DevAllowLoopback=false and CIDR doesn't cover it.
	h := startHarness(t, func(c *Config) {
		c.DevAllowLoopback = false
		c.AllowedClientCIDRs = []string{"10.250.0.0/24"}
	}, Policy{AllowHosts: []string{"x.test"}, AllowedPorts: []int{80}})
	client := h.httpClient(t)
	resp, err := client.Get("http://x.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || resp.Header.Get("X-Airlock-Reason") != "client_not_allowed" {
		t.Fatalf("loopback client status=%d reason=%q", resp.StatusCode, resp.Header.Get("X-Airlock-Reason"))
	}
	// Connect error -> 502 connect_timeout (loopback dev mode allowed).
	h2 := startHarness(t, nil, Policy{SandboxID: "sbx", AllowHosts: []string{"down.test"}, AllowedPorts: []int{80}})
	// backend stays empty -> dialer returns error
	resp, err = h2.httpClient(t).Get("http://down.test/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 502 || resp.Header.Get("X-Airlock-Reason") != ReasonConnectTimeout {
		t.Fatalf("connect error status=%d reason=%q body=%q", resp.StatusCode, resp.Header.Get("X-Airlock-Reason"), b)
	}
	// Invalid target host.
	h3 := startHarness(t, nil, Policy{AllowHosts: []string{"x.test"}, AllowedPorts: []int{80}})
	conn, err := net.DialTimeout("tcp", h3.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "GET http://bad host/ HTTP/1.1\r\nHost: bad host\r\n\r\n")
	line, _ := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if !strings.Contains(line, "400") {
		t.Errorf("invalid host request line=%q", line)
	}
}

func TestProxyReportsAllowedWhenClientClosesEarly(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, strings.Repeat("x", 2<<20))
	}))
	defer backend.Close()
	h := startHarness(t, nil, Policy{
		SandboxID: "sbearly", AllowHosts: []string{"allowed.test"}, AllowedPorts: []int{80},
	})
	h.backend = strings.TrimPrefix(backend.URL, "http://")

	conn, err := net.DialTimeout("tcp", h.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("status=%q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read response headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := io.ReadFull(br, make([]byte, 32)); err != nil {
		t.Fatalf("read response body: %v", err)
	}
	_ = conn.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		evs := h.rep.Events()
		if len(evs) > 0 {
			if !evs[0].Allowed {
				t.Fatalf("event=%+v want allowed", evs[0])
			}
			if evs[0].BytesDown <= 0 {
				t.Errorf("event bytes_down=%d want >0", evs[0].BytesDown)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("allowed event was not reported after early client close")
}
