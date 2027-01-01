package egress

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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
	policy := Policy{SandboxID: "sbq", TenantID: "tq", AllowHosts: []string{"tunnel.test"}, AllowedPorts: []int{443}, MaxBytes: 8, AllowPlaintextConnect: true}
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

func TestValidateIPTransitionPrefixesAndSpecifics(t *testing.T) {
	for _, s := range []string{"2002::1", "2002:c000:0201::1", "2001::1", "::10.0.0.1", "::ffff:192.168.1.1"} {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad ip %q", s)
		}
		if _, ok := ValidateIP(ip); ok {
			t.Errorf("ValidateIP(%s) allowed; transition/embedded private address must be rejected", s)
		}
	}
	// Explicit policy opt-in relaxes only private/metadata, never malformed input.
	if _, ok := ValidateIPWithPolicy(net.ParseIP("10.0.0.1"), true, false); !ok {
		t.Error("allowPrivate should relax private rejection")
	}
	if _, ok := ValidateIPWithPolicy(net.ParseIP("169.254.169.254"), true, false); ok {
		t.Error("allowPrivate must not relax metadata rejection")
	}
	if _, ok := ValidateIPWithPolicy(net.ParseIP("169.254.169.254"), false, true); !ok {
		t.Error("allowMetadata should relax metadata rejection")
	}
	if _, ok := ValidateIPWithPolicy(nil, true, true); ok {
		t.Error("nil IP must never be allowed")
	}
}

func TestHostAllowedNormalization(t *testing.T) {
	if !HostAllowed("münich.example", []string{"xn--mnich-kva.example"}) {
		t.Error("unicode host should match punycode allowlist entry")
	}
	if !HostAllowed("xn--mnich-kva.example", []string{"münich.example"}) {
		t.Error("punycode host should match unicode allowlist entry")
	}
	if !HostAllowed("2606:4700:4700:0:0:0:0:1111", []string{"2606:4700:4700::1111"}) {
		t.Error("non-canonical IPv6 literal should match canonical allowlist entry")
	}
	if !HostAllowed("2606:4700:4700::1111", []string{"2606:4700:4700:0:0:0:0:1111"}) {
		t.Error("canonical IPv6 literal should match non-canonical allowlist entry")
	}
	if HostAllowed("", []string{""}) || HostAllowed("a.test", []string{""}) {
		t.Error("empty allowlist entry must never match")
	}
}

// mutableResolver lets a test change the resolved policy between requests.
type mutableResolver struct {
	mu sync.Mutex
	p  Policy
}

func (r *mutableResolver) set(p Policy) {
	r.mu.Lock()
	r.p = p
	r.mu.Unlock()
}

func (r *mutableResolver) Resolve(ctx context.Context, clientIP net.IP) (Policy, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.p, nil
}

func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func tlsEchoServer(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"tunnel.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func connectRequest(t *testing.T, proxyAddr, target string) (net.Conn, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT status: %v", err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT headers: %v", err)
		}
		if l == "\r\n" {
			break
		}
	}
	return conn, line
}

func TestProxyPlainHTTPHardByteCap(t *testing.T) {
	const limit = 400
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, strings.Repeat("x", 8192))
	}))
	defer backend.Close()
	h := startHarness(t, nil, Policy{
		SandboxID: "sbcap", AllowHosts: []string{"cap.test"}, AllowedPorts: []int{80}, MaxBytes: limit,
	})
	h.backend = strings.TrimPrefix(backend.URL, "http://")

	resp, err := h.httpClient(t).Get("http://cap.test/")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if len(body) >= 4096 {
		t.Fatalf("response was not capped: read %d bytes with limit %d", len(body), limit)
	}
	ev := waitEvent(t, h.rep, 1)
	last := ev[len(ev)-1]
	if total := last.BytesUp + last.BytesDown; total > limit {
		t.Errorf("accounted bytes %d exceed hard limit %d (event=%+v)", total, limit, last)
	}
	if !last.Allowed {
		t.Errorf("event=%+v want allowed with truncated transfer", last)
	}
}

func TestProxyConnectSNIBinding(t *testing.T) {
	backend := tlsEchoServer(t)
	policy := Policy{SandboxID: "sbsni", AllowHosts: []string{"tunnel.test"}, AllowedPorts: []int{443}}
	h := startHarness(t, nil, policy)
	h.backend = backend

	// Matching SNI succeeds over TLS.
	conn, line := connectRequest(t, h.addr, "tunnel.test:443")
	if !strings.Contains(line, "200") {
		t.Fatalf("CONNECT status=%q", line)
	}
	tc := tls.Client(conn, &tls.Config{ServerName: "tunnel.test", InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake through proxy: %v", err)
	}
	if _, err := io.WriteString(tc, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(tc, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("tls echo=%q err=%v", buf, err)
	}
	_ = tc.Close()
	waitEvent(t, h.rep, 1)

	// SNI for another virtual host on the same IP is rejected.
	conn2, _ := connectRequest(t, h.addr, "tunnel.test:443")
	tc2 := tls.Client(conn2, &tls.Config{ServerName: "attacker.test", InsecureSkipVerify: true})
	if err := tc2.Handshake(); err == nil {
		t.Fatal("handshake with mismatched SNI should be rejected")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h.rep.Denied(ReasonSNIMismatch) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if h.rep.Denied(ReasonSNIMismatch) == 0 {
		t.Error("missing sni_mismatch denial event")
	}

	// Plaintext traffic inside CONNECT is rejected by default.
	conn3, _ := connectRequest(t, h.addr, "tunnel.test:443")
	_, _ = io.WriteString(conn3, "GET / HTTP/1.1\r\nHost: tunnel.test\r\n\r\n")
	_ = conn3.SetReadDeadline(time.Now().Add(2 * time.Second))
	tmp := make([]byte, 16)
	if _, err := conn3.Read(tmp); err == nil {
		t.Error("plaintext CONNECT tunnel should be closed by default")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h.rep.Denied(ReasonSNIRequired) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if h.rep.Denied(ReasonSNIRequired) == 0 {
		t.Error("missing sni_required denial event")
	}
}

func TestProxyConcurrentConnectSharedBudget(t *testing.T) {
	echo := echoServer(t)
	const limit = 1000
	h := startHarness(t, nil, Policy{
		SandboxID: "sbshare", AllowHosts: []string{"tunnel.test"}, AllowedPorts: []int{443},
		MaxBytes: limit, AllowPlaintextConnect: true,
	})
	h.backend = echo

	const clients = 4
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, line := connectRequest(t, h.addr, "tunnel.test:443")
			if !strings.Contains(line, "200") {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = conn.Write([]byte(strings.Repeat("y", 8192)))
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}()
	}
	wg.Wait()
	evs := waitEvent(t, h.rep, clients)
	var total int64
	for _, ev := range evs {
		if ev.Method == http.MethodConnect && ev.Allowed {
			total += ev.BytesUp + ev.BytesDown
		}
	}
	if total == 0 || total > limit {
		t.Fatalf("shared CONNECT budget accounted %d bytes across %d tunnels, want (0,%d]", total, clients, limit)
	}
}

func TestProxyQuotaDayRollover(t *testing.T) {
	echo := echoServer(t)
	res := &mutableResolver{}
	day1 := Policy{
		SandboxID: "sbday", AllowHosts: []string{"tunnel.test"}, AllowedPorts: []int{443},
		MaxBytes: 8, QuotaDay: "2026-01-01", AllowPlaintextConnect: true,
	}
	res.set(day1)
	h := startHarness(t, func(c *Config) { c.Resolver = res }, day1)
	h.backend = echo

	ping := func() string {
		conn, line := connectRequest(t, h.addr, "tunnel.test:443")
		if !strings.Contains(line, "200") {
			return line
		}
		_, _ = io.WriteString(conn, "ping")
		buf := make([]byte, 4)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.ReadFull(conn, buf)
		_ = conn.Close()
		return line
	}
	if line := ping(); !strings.Contains(line, "200") {
		t.Fatalf("first CONNECT failed: %q", line)
	}
	// Same day budget is spent (4 up + 4 down) -> denied.
	if line := ping(); !strings.Contains(line, "429") {
		t.Fatalf("exhausted day1 CONNECT line=%q want 429", line)
	}
	// New UTC day resets the meter and allows traffic again.
	day2 := day1
	day2.QuotaDay = "2026-01-02"
	res.set(day2)
	if line := ping(); !strings.Contains(line, "200") {
		t.Fatalf("day2 CONNECT after rollover line=%q want 200", line)
	}
}

func TestProxyRemainingBudgetNotDoubleCounted(t *testing.T) {
	echo := echoServer(t)
	res := &mutableResolver{}
	base := Policy{
		SandboxID: "sbrem", AllowHosts: []string{"tunnel.test"}, AllowedPorts: []int{443},
		MaxBytes: 20, QuotaDay: "2026-02-01", AllowPlaintextConnect: true,
	}
	res.set(base)
	h := startHarness(t, func(c *Config) { c.Resolver = res }, base)
	h.backend = echo

	send := func() bool {
		conn, line := connectRequest(t, h.addr, "tunnel.test:443")
		if !strings.Contains(line, "200") {
			return false
		}
		_, _ = io.WriteString(conn, "ping")
		buf := make([]byte, 4)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := io.ReadFull(conn, buf)
		_ = conn.Close()
		return err == nil
	}
	if !send() {
		t.Fatal("first tunnel failed")
	}
	// CP now reports only the remaining 12 bytes (it already subtracted the
	// 8 bytes used above). The proxy must not subtract them again.
	second := base
	second.MaxBytes = 12
	res.set(second)
	if !send() {
		t.Fatal("second tunnel falsely denied: remaining budget double-counted")
	}
	// Exhausted signal (<0) is honoured immediately.
	third := base
	third.MaxBytes = -1
	res.set(third)
	if send() {
		t.Fatal("negative budget (exhausted) should deny")
	}
}
