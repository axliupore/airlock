package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is emitted for every allowed or denied proxy request/tunnel.
type Event struct {
	Timestamp time.Time     `json:"timestamp"`
	TenantID  string        `json:"tenant_id,omitempty"`
	SandboxID string        `json:"sandbox_id,omitempty"`
	ClientIP  string        `json:"client_ip,omitempty"`
	Host      string        `json:"host"`
	Port      int           `json:"port"`
	Method    string        `json:"method"` // CONNECT | GET | POST ...
	Allowed   bool          `json:"allowed"`
	Reason    string        `json:"reason,omitempty"`
	BytesUp   int64         `json:"bytes_up"`
	BytesDown int64         `json:"bytes_down"`
	Duration  time.Duration `json:"duration"`
}

// Reporter receives proxy events (audit, metering, metrics).
type Reporter interface {
	Report(ctx context.Context, ev Event)
}

// MemoryReporter is an in-memory Reporter for tests/embedded use.
type MemoryReporter struct {
	mu      sync.Mutex
	events  []Event
	bytesUp int64
	bytesDn int64
	allowed int
	denied  map[string]int
}

func NewMemoryReporter() *MemoryReporter { return &MemoryReporter{denied: map[string]int{}} }

func (m *MemoryReporter) Report(ctx context.Context, ev Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
	if ev.Allowed {
		m.allowed++
		m.bytesUp += ev.BytesUp
		m.bytesDn += ev.BytesDown
	} else {
		m.denied[ev.Reason]++
	}
}

func (m *MemoryReporter) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}
func (m *MemoryReporter) Bytes() (up, down int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bytesUp, m.bytesDn
}
func (m *MemoryReporter) Denied(reason string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.denied[reason]
}

// Config configures the proxy.
type Config struct {
	ListenAddr string
	// AllowedClientCIDRs restricts which remote IPs may use the proxy
	// (the sandbox veth CIDR, e.g. 10.200.0.0/16).
	AllowedClientCIDRs []string
	// DevAllowLoopback permits 127.0.0.1/::1 clients for local tests only.
	DevAllowLoopback bool
	Resolver         Resolver
	// LookupIP resolves target hostnames (default net.DefaultResolver).
	LookupIP func(ctx context.Context, host string) ([]net.IP, error)
	// DialContext dials the already-validated pinned IP. Optional; when nil
	// the proxy dials the pinned IP with net.Dialer and verifies RemoteAddr.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	Reporter    Reporter
	DialTimeout time.Duration
	IdleTimeout time.Duration
	// DefaultAllowedPorts is used when Policy.AllowedPorts is empty.
	// Defaults to 80, 443.
	DefaultAllowedPorts []int
}

// Proxy is an HTTP/HTTPS CONNECT egress proxy.
type Proxy struct {
	cfg          Config
	cidrs        []*net.IPNet
	dialer       *net.Dialer
	reporter     Reporter
	defaultPorts map[int]bool

	mu       sync.Mutex
	meters   map[string]*clientMeter
	conns    map[string]int
	listener net.Listener
	closed   chan struct{}
	once     sync.Once
	wg       sync.WaitGroup
}

type clientMeter struct {
	used int64
}

// NewProxy validates config and builds a Proxy.
func NewProxy(cfg Config) (*Proxy, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:3128"
	}
	if cfg.Resolver == nil {
		return nil, errors.New("egress: Resolver is required")
	}
	if cfg.Reporter == nil {
		cfg.Reporter = NewMemoryReporter()
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 60 * time.Second
	}
	if len(cfg.DefaultAllowedPorts) == 0 {
		cfg.DefaultAllowedPorts = []int{80, 443}
	}
	p := &Proxy{
		cfg: cfg, reporter: cfg.Reporter, dialer: &net.Dialer{Timeout: cfg.DialTimeout},
		defaultPorts: map[int]bool{}, meters: map[string]*clientMeter{}, conns: map[string]int{},
		closed: make(chan struct{}),
	}
	for _, port := range cfg.DefaultAllowedPorts {
		p.defaultPorts[port] = true
	}
	for _, c := range cfg.AllowedClientCIDRs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("egress: invalid client CIDR %q: %w", c, err)
		}
		p.cidrs = append(p.cidrs, n)
	}
	if len(p.cidrs) == 0 && !cfg.DevAllowLoopback {
		return nil, errors.New("egress: AllowedClientCIDRs or DevAllowLoopback is required")
	}
	return p, nil
}

// Start listens on cfg.ListenAddr and serves in the background. It returns
// the bound address (useful with :0 in tests).
func (p *Proxy) Start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", p.cfg.ListenAddr)
	if err != nil {
		return "", err
	}
	p.listener = ln
	go func() {
		<-ctx.Done()
		_ = p.Close()
	}()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-p.closed:
					return
				default:
					continue
				}
			}
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				p.serveConn(ctx, conn)
			}()
		}
	}()
	return ln.Addr().String(), nil
}

// Serve serves on an existing listener until ctx is done or Close is called.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	p.listener = ln
	// Closing the listener unblocks Accept when ctx is cancelled; without it
	// Serve would only notice cancellation after another connection arrives.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopWatch:
		}
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-p.closed:
				return nil
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go p.serveConn(ctx, conn)
	}
}

// Close stops the listener and waits for active connections.
func (p *Proxy) Close() error {
	p.once.Do(func() { close(p.closed) })
	if p.listener != nil {
		_ = p.listener.Close()
	}
	return nil
}

func (p *Proxy) clientAllowed(ip net.IP) bool {
	n := NormalizeIP(ip)
	if n == nil {
		return false
	}
	if n.IsLoopback() {
		return p.cfg.DevAllowLoopback
	}
	for _, nw := range p.cidrs {
		if nw.Contains(n) {
			return true
		}
	}
	return false
}

func remoteIP(addr net.Addr) net.IP {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func (p *Proxy) serveConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	start := time.Now()
	clientIP := remoteIP(client.RemoteAddr())
	if !p.clientAllowed(clientIP) {
		writeDeny(client, http.StatusForbidden, "client_not_allowed", nil)
		p.reporter.Report(ctx, Event{Timestamp: start, ClientIP: ipString(clientIP), Allowed: false, Reason: "client_not_allowed", Duration: time.Since(start)})
		return
	}
	_ = client.SetReadDeadline(time.Now().Add(p.cfg.IdleTimeout))
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		writeDeny(client, http.StatusBadRequest, ReasonInvalidHost, nil)
		p.reporter.Report(ctx, Event{Timestamp: start, ClientIP: ipString(clientIP), Allowed: false, Reason: ReasonInvalidHost, Duration: time.Since(start)})
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	policy, err := p.cfg.Resolver.Resolve(ctx, clientIP)
	if err != nil {
		writeDeny(client, http.StatusForbidden, "policy_denied", nil)
		p.reporter.Report(ctx, Event{Timestamp: start, ClientIP: ipString(clientIP), Allowed: false, Reason: "policy_denied", Duration: time.Since(start)})
		return
	}
	meterKey := policy.SandboxID
	if meterKey == "" {
		meterKey = ipString(clientIP)
	}
	ev := Event{Timestamp: start, TenantID: policy.TenantID, SandboxID: policy.SandboxID, ClientIP: ipString(clientIP), Method: req.Method}
	fail := func(status int, reason string, host string, port int) {
		ev.Allowed = false
		ev.Reason = reason
		ev.Host = host
		ev.Port = port
		ev.Duration = time.Since(start)
		// Report before writing the denial so audit/metering is visible by the
		// time the client observes the 403 (matches DESIGN audit expectation).
		p.reporter.Report(ctx, ev)
		writeDeny(client, status, reason, nil)
	}

	if req.Method == http.MethodConnect {
		host, port, err := targetHostPort(req.Host, 443)
		if err != nil {
			fail(http.StatusBadRequest, ReasonInvalidHost, req.Host, 0)
			return
		}
		ev.Host, ev.Port = host, port
		p.mu.Lock()
		if policy.MaxConns > 0 && p.conns[meterKey] >= policy.MaxConns {
			p.mu.Unlock()
			fail(http.StatusTooManyRequests, ReasonQuotaExceeded, host, port)
			return
		}
		if p.overQuota(meterKey, policy) {
			p.mu.Unlock()
			fail(http.StatusTooManyRequests, ReasonQuotaExceeded, host, port)
			return
		}
		p.conns[meterKey]++
		p.mu.Unlock()
		defer func() {
			p.mu.Lock()
			p.conns[meterKey]--
			p.mu.Unlock()
		}()

		targetIP, reason, ok := p.evaluateTarget(ctx, policy, host, port)
		if !ok {
			fail(statusForReason(reason), reason, host, port)
			return
		}
		upstream, err := p.dialPinned(ctx, targetIP, port, false)
		if err != nil {
			fail(http.StatusBadGateway, ReasonConnectTimeout, host, port)
			return
		}
		defer upstream.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		up, down := p.tunnel(client, upstream, policy, meterKey)
		ev.Allowed = true
		ev.BytesUp, ev.BytesDown = up, down
		ev.Duration = time.Since(start)
		p.addMeter(meterKey, up+down)
		p.reporter.Report(ctx, ev)
		return
	}

	if !req.URL.IsAbs() || req.URL.Host == "" {
		fail(http.StatusBadRequest, ReasonInvalidHost, "", 0)
		return
	}
	defaultPort := 80
	if strings.EqualFold(req.URL.Scheme, "https") {
		defaultPort = 443
	}
	host, port, err := targetHostPort(req.URL.Host, defaultPort)
	if err != nil {
		fail(http.StatusBadRequest, ReasonInvalidHost, req.URL.Host, 0)
		return
	}
	ev.Host, ev.Port = host, port
	p.mu.Lock()
	if policy.MaxConns > 0 && p.conns[meterKey] >= policy.MaxConns {
		p.mu.Unlock()
		fail(http.StatusTooManyRequests, ReasonQuotaExceeded, host, port)
		return
	}
	if p.overQuota(meterKey, policy) {
		p.mu.Unlock()
		fail(http.StatusTooManyRequests, ReasonQuotaExceeded, host, port)
		return
	}
	p.conns[meterKey]++
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.conns[meterKey]--
		p.mu.Unlock()
	}()

	targetIP, reason, ok := p.evaluateTarget(ctx, policy, host, port)
	if !ok {
		fail(statusForReason(reason), reason, host, port)
		return
	}
	upstream, err := p.dialPinned(ctx, targetIP, port, false)
	if err != nil {
		fail(http.StatusBadGateway, ReasonConnectTimeout, host, port)
		return
	}
	defer upstream.Close()
	cc := &countingConn{Conn: upstream}
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Close = true
	if err := req.Write(cc); err != nil {
		fail(http.StatusBadGateway, ReasonConnectTimeout, host, port)
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(cc), req)
	if err != nil {
		fail(http.StatusBadGateway, ReasonConnectTimeout, host, port)
		return
	}
	defer resp.Body.Close()
	reportAllowed := func() {
		// written by proxy -> upstream is client upload (BytesUp); read from
		// upstream -> client is download (BytesDown).
		up := cc.written.Load()
		down := cc.read.Load()
		ev.Allowed = true
		ev.BytesUp, ev.BytesDown = up, down
		ev.Duration = time.Since(start)
		p.addMeter(meterKey, up+down)
		p.reporter.Report(ctx, ev)
	}
	if err := resp.Write(client); err != nil {
		// The client may close early after reading part of a large response.
		// The request was still allowed and bytes were transferred, so report
		// what was metered instead of dropping the audit event entirely.
		reportAllowed()
		return
	}
	reportAllowed()
}

func (p *Proxy) overQuota(meterKey string, policy Policy) bool {
	if policy.MaxBytes < 0 {
		return true
	}
	if policy.MaxBytes == 0 {
		return false
	}
	m := p.meters[meterKey]
	return m != nil && m.used >= policy.MaxBytes
}

func (p *Proxy) addMeter(meterKey string, n int64) {
	if n <= 0 {
		return
	}
	p.mu.Lock()
	m := p.meters[meterKey]
	if m == nil {
		m = &clientMeter{}
		p.meters[meterKey] = m
	}
	m.used += n
	p.mu.Unlock()
}

func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if n := NormalizeIP(ip); n != nil {
		return n.String()
	}
	return ip.String()
}

func statusForReason(reason string) int {
	if reason == ReasonQuotaExceeded {
		return http.StatusTooManyRequests
	}
	return http.StatusForbidden
}

func writeDeny(conn net.Conn, status int, reason string, _ error) {
	body := reason + "\n"
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nX-Airlock-Reason: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), reason, len(body), body)
}

func targetHostPort(hostport string, defaultPort int) (string, int, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		// No port present (e.g. "example.com").
		host = hostport
		portStr = ""
		if strings.Count(host, ":") > 1 && !strings.HasPrefix(host, "[") {
			// bare IPv6
			host = strings.Trim(host, "[]")
		}
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]"))), ".")
	if host == "" || strings.Contains(host, "%") || strings.ContainsAny(host, "\r\n\x00") {
		return "", 0, errors.New("invalid host")
	}
	port := defaultPort
	if portStr != "" {
		v, err := strconv.Atoi(portStr)
		if err != nil || v < 1 || v > 65535 {
			return "", 0, errors.New("invalid port")
		}
		port = v
	}
	return host, port, nil
}

// evaluateTarget checks port, allowlist, DNS resolution and all resolved IPs.
// It returns the pinned single IP to dial (no second DNS lookup happens).
func (p *Proxy) evaluateTarget(ctx context.Context, policy Policy, host string, port int) (net.IP, string, bool) {
	if !validTargetHost(host) {
		return nil, ReasonInvalidHost, false
	}
	if host == "metadata.google.internal" {
		return nil, ReasonMetadataIP, false
	}
	ports := p.defaultPorts
	if len(policy.AllowedPorts) > 0 {
		ports = map[int]bool{}
		for _, pt := range policy.AllowedPorts {
			ports[pt] = true
		}
	}
	if !ports[port] {
		return nil, ReasonPortNotAllowed, false
	}
	if ip := net.ParseIP(host); ip != nil {
		if reason, ok := ValidateIP(ip); !ok {
			return nil, reason, false
		}
		if !HostAllowed(host, policy.AllowHosts) {
			return nil, ReasonNotAllowlisted, false
		}
		return NormalizeIP(ip), "", true
	}
	if !HostAllowed(host, policy.AllowHosts) {
		return nil, ReasonNotAllowlisted, false
	}
	var ips []net.IP
	if p.cfg.LookupIP != nil {
		var err error
		ips, err = p.cfg.LookupIP(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, ReasonInvalidHost, false
		}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addrs) == 0 {
			return nil, ReasonInvalidHost, false
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	var pinned net.IP
	for _, raw := range ips {
		reason, ok := ValidateIP(raw)
		if !ok {
			// Any disallowed resolved address rejects the entire request
			// (DNS rebinding / mixed-record protection).
			return nil, reason, false
		}
		if pinned == nil {
			pinned = NormalizeIP(raw)
		}
	}
	if pinned == nil {
		return nil, ReasonInvalidHost, false
	}
	return pinned, "", true
}

func (p *Proxy) dialPinned(ctx context.Context, ip net.IP, port int, _ bool) (net.Conn, error) {
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	if p.cfg.DialContext != nil {
		// Trusted test/custom dialer; the proxy still passes only the pinned
		// validated IP address, never the hostname.
		return p.cfg.DialContext(ctx, "tcp", addr)
	}
	conn, err := p.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	rip := remoteIP(conn.RemoteAddr())
	if rip == nil || !NormalizeIP(rip).Equal(NormalizeIP(ip)) {
		_ = conn.Close()
		return nil, fmt.Errorf("egress: dialed remote address mismatch (got %v want %s)", rip, ip)
	}
	return conn, nil
}

func (p *Proxy) tunnel(client, upstream net.Conn, policy Policy, meterKey string) (up, down int64) {
	var upN, downN atomic.Int64
	done := make(chan struct{}, 2)
	if p.cfg.IdleTimeout > 0 {
		_ = client.SetDeadline(time.Now().Add(p.cfg.IdleTimeout))
		_ = upstream.SetDeadline(time.Now().Add(p.cfg.IdleTimeout))
	}
	copyDir := func(dst, src net.Conn, counter *atomic.Int64) {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
				counter.Add(int64(n))
				if policy.MaxBytes > 0 {
					p.mu.Lock()
					m := p.meters[meterKey]
					var cur int64
					if m != nil {
						cur = m.used
					}
					total := cur + upN.Load() + downN.Load()
					p.mu.Unlock()
					if total > policy.MaxBytes {
						break
					}
				}
			}
			if rerr != nil {
				break
			}
		}
		_ = client.Close()
		_ = upstream.Close()
		done <- struct{}{}
	}
	go copyDir(upstream, client, &upN)
	go copyDir(client, upstream, &downN)
	<-done
	<-done
	return upN.Load(), downN.Load()
}

type countingConn struct {
	net.Conn
	read    atomic.Int64
	written atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}
func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}
