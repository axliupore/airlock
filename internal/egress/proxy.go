package egress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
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

// clientMeter is the per-sandbox, per-UTC-day hard byte budget shared by all
// connections of one sandbox on this proxy instance.
type clientMeter struct {
	day      string
	used     int64
	limit    int64 // 0 = unlimited, < 0 = already exhausted
	lastUsed time.Time
}

const (
	maxMeterEntries = 4096
	meterIdleTTL    = 48 * time.Hour
)

var errQuotaExceeded = errors.New("egress: byte quota exceeded")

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
	p.mu.Lock()
	p.listener = ln
	p.mu.Unlock()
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
	p.mu.Lock()
	p.listener = ln
	p.mu.Unlock()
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
	p.mu.Lock()
	ln := p.listener
	p.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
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

// prepareMeter creates or rolls the per-day budget meter for key. The first
// resolved MaxBytes of a UTC day is the day's baseline; later resolves that
// return a smaller "remaining" value must not be compared against the local
// usage delta again (that would double-count this proxy's own reported bytes).
func (p *Proxy) prepareMeter(key string, policy Policy) {
	p.mu.Lock()
	defer p.mu.Unlock()
	day := policy.QuotaDay
	if day == "" {
		day = time.Now().UTC().Format("2006-01-02")
	}
	now := time.Now()
	m := p.meters[key]
	if m == nil {
		if len(p.meters) >= maxMeterEntries {
			p.pruneMetersLocked(now)
		}
		m = &clientMeter{}
		p.meters[key] = m
	}
	if m.day != day {
		m.day = day
		m.used = 0
		m.limit = policy.MaxBytes
	} else if policy.MaxBytes < 0 {
		// The control plane says the tenant is exhausted: enforce immediately.
		m.limit = -1
	}
	m.lastUsed = now
}

func (p *Proxy) pruneMetersLocked(now time.Time) {
	for k, m := range p.meters {
		if now.Sub(m.lastUsed) > meterIdleTTL {
			delete(p.meters, k)
		}
	}
	// Still full of fresh entries: drop expired-day entries first, then the
	// least recently used entries. Evicting by lastUsed (rather than
	// arbitrarily) keeps the accounting of active sandboxes intact; a victim
	// only loses usage it accumulated while sitting idle.
	if len(p.meters) >= maxMeterEntries {
		today := now.UTC().Format("2006-01-02")
		for k, m := range p.meters {
			if m.day != today {
				delete(p.meters, k)
			}
		}
	}
	if len(p.meters) >= maxMeterEntries {
		ids := make([]string, 0, len(p.meters))
		for k := range p.meters {
			ids = append(ids, k)
		}
		sort.Slice(ids, func(i, j int) bool {
			return p.meters[ids[i]].lastUsed.Before(p.meters[ids[j]].lastUsed)
		})
		for _, k := range ids {
			if len(p.meters) < maxMeterEntries {
				break
			}
			delete(p.meters, k)
		}
	}
}

// exhausted reports whether the sandbox's day budget is already spent.
func (p *Proxy) exhausted(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.meters[key]
	if m == nil {
		return false
	}
	if m.limit < 0 {
		return true
	}
	return m.limit > 0 && m.used >= m.limit
}

// reserveBudget atomically reserves up to n bytes from the shared day budget
// and returns the number actually available (0 means the budget is exhausted).
func (p *Proxy) reserveBudget(key string, n int64) int64 {
	if n <= 0 {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.meters[key]
	if m == nil {
		return n // unmetered
	}
	if m.limit < 0 {
		return 0
	}
	if m.limit == 0 {
		m.used += n
		m.lastUsed = time.Now()
		return n
	}
	avail := m.limit - m.used
	if avail <= 0 {
		return 0
	}
	if n > avail {
		n = avail
	}
	m.used += n
	m.lastUsed = time.Now()
	return n
}

// ReleaseMeter drops the meter for a sandbox id (call on sandbox destroy).
func (p *Proxy) ReleaseMeter(sandboxID string) {
	p.mu.Lock()
	delete(p.meters, sandboxID)
	p.mu.Unlock()
}

func (p *Proxy) acquireConn(key string, max int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if max > 0 && p.conns[key] >= max {
		return false
	}
	p.conns[key]++
	return true
}

func (p *Proxy) releaseConn(key string) {
	p.mu.Lock()
	if p.conns[key] > 0 {
		p.conns[key]--
	}
	if p.conns[key] <= 0 {
		delete(p.conns, key)
	}
	p.mu.Unlock()
}

func (p *Proxy) serveConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	start := time.Now()
	clientIP := remoteIP(client.RemoteAddr())
	if !p.clientAllowed(clientIP) {
		// Drain the request headers (bounded) before replying. Some HTTP
		// clients (notably Go's transport) still have the request write in
		// flight when a proxy replies and closes immediately, which surfaces
		// as an "unsolicited response" error instead of the 403. Reading the
		// bounded headers first makes the rejection deterministic without
		// letting a disallowed client make the proxy buffer unbounded input.
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = http.ReadRequest(bufio.NewReader(&io.LimitedReader{R: client, N: 64 << 10}))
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
	p.prepareMeter(meterKey, policy)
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
		if !p.acquireConn(meterKey, policy.MaxConns) {
			fail(http.StatusTooManyRequests, ReasonQuotaExceeded, host, port)
			return
		}
		defer p.releaseConn(meterKey)
		if p.exhausted(meterKey) {
			fail(http.StatusTooManyRequests, ReasonQuotaExceeded, host, port)
			return
		}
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
		// Bind the tunnel to the allowlisted target: inspect the TLS
		// ClientHello (without terminating TLS) and require the SNI to match.
		// Explicitly opted-in plaintext CONNECT is not inspected: peeking for
		// a ClientHello would deadlock server-speaks-first protocols (the
		// client waits for the server banner while the proxy waits for bytes).
		var clientR io.Reader = br
		if !policy.AllowPlaintextConnect {
			_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
			var reason string
			clientR, reason = inspectTunnel(br, host, policy)
			_ = client.SetReadDeadline(time.Time{})
			if reason != "" {
				ev.Allowed = false
				ev.Reason = reason
				ev.Duration = time.Since(start)
				p.reporter.Report(ctx, ev)
				return
			}
		}
		up, down := p.tunnel(clientR, client, upstream, meterKey)
		ev.Allowed = true
		ev.BytesUp, ev.BytesDown = up, down
		ev.Duration = time.Since(start)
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
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		fail(http.StatusBadRequest, ReasonInvalidHost, req.URL.Host, 0)
		return
	}
	ev.Host, ev.Port = host, port
	if !p.acquireConn(meterKey, policy.MaxConns) {
		fail(http.StatusTooManyRequests, ReasonQuotaExceeded, host, port)
		return
	}
	defer p.releaseConn(meterKey)
	if p.exhausted(meterKey) {
		fail(http.StatusTooManyRequests, ReasonQuotaExceeded, host, port)
		return
	}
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
	budget := func(n int64) int64 { return p.reserveBudget(meterKey, n) }
	cc := &countingConn{Conn: &budgetConn{Conn: upstream, reserve: budget}}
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
		p.reporter.Report(ctx, ev)
	}
	// Stream the response through the budget-aware upstream connection. If
	// the budget runs out, resp.Write stops at the limit and errQuotaExceeded
	// is returned; the connection is closed and the truncation is audited.
	if err := resp.Write(client); err != nil {
		reportAllowed()
		return
	}
	reportAllowed()
}

// budgetConn enforces the shared per-sandbox byte budget on every byte read
// from or written to the upstream connection.
type budgetConn struct {
	net.Conn
	reserve func(int64) int64
}

func (c *budgetConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		allowed := c.reserve(int64(n))
		if allowed < int64(n) {
			if allowed > 0 {
				return int(allowed), errQuotaExceeded
			}
			return 0, errQuotaExceeded
		}
	}
	return n, err
}

func (c *budgetConn) Write(p []byte) (int, error) {
	allowed := c.reserve(int64(len(p)))
	if allowed <= 0 {
		return 0, errQuotaExceeded
	}
	n, err := c.Conn.Write(p[:allowed])
	if err == nil && allowed < int64(len(p)) {
		err = errQuotaExceeded
	}
	return n, err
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
	host = strings.Trim(host, "[]")
	h, ok := normalizeHost(host)
	if !ok || h == "" || strings.Contains(h, "%") || strings.ContainsAny(h, "\r\n\x00") {
		return "", 0, errors.New("invalid host")
	}
	host = h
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
	if host == "metadata.google.internal" && !policy.AllowMetadataIPs {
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
		if reason, ok := ValidateIPWithPolicy(ip, policy.AllowPrivateIPs, policy.AllowMetadataIPs); !ok {
			return nil, reason, false
		}
		if !policy.AllowAllHosts && !HostAllowed(host, policy.AllowHosts) {
			return nil, ReasonNotAllowlisted, false
		}
		return NormalizeIP(ip), "", true
	}
	if !policy.AllowAllHosts && !HostAllowed(host, policy.AllowHosts) {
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
		reason, ok := ValidateIPWithPolicy(raw, policy.AllowPrivateIPs, policy.AllowMetadataIPs)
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

// tunnel copies bytes in both directions through the shared day budget. Every
// read resets the idle deadline on both connections, so an active tunnel is
// not killed at a fixed lifetime.
func (p *Proxy) tunnel(clientR io.Reader, client, upstream net.Conn, meterKey string) (up, down int64) {
	var upN, downN atomic.Int64
	done := make(chan struct{}, 2)
	idle := p.cfg.IdleTimeout
	refresh := func() {
		if idle <= 0 {
			return
		}
		d := time.Now().Add(idle)
		_ = client.SetDeadline(d)
		_ = upstream.SetDeadline(d)
	}
	refresh()
	copyDir := func(dst net.Conn, src io.Reader, counter *atomic.Int64) {
		buf := make([]byte, 32*1024)
		for {
			refresh()
			n, rerr := src.Read(buf)
			if n > 0 {
				allowed := p.reserveBudget(meterKey, int64(n))
				if allowed > 0 {
					if _, werr := dst.Write(buf[:allowed]); werr != nil {
						break
					}
					counter.Add(allowed)
				}
				if allowed < int64(n) {
					break
				}
				refresh()
			}
			if rerr != nil {
				break
			}
		}
		_ = client.Close()
		_ = upstream.Close()
		done <- struct{}{}
	}
	go copyDir(upstream, clientR, &upN)
	go copyDir(client, upstream, &downN)
	<-done
	<-done
	return upN.Load(), downN.Load()
}

// --- CONNECT TLS SNI binding ---

const (
	clientHelloTLS       = "tls"
	clientHelloPlaintext = "plaintext"
	clientHelloInvalid   = "invalid"
	maxClientHelloBytes  = 64 << 10
)

// inspectTunnel reads the first bytes the client sends after CONNECT and
// decides whether the tunnel may proceed. For TLS it requires a ClientHello
// whose SNI equals the allowlisted CONNECT target host (IP-literal targets
// may omit SNI). Non-TLS traffic is rejected unless the policy explicitly
// enables plaintext CONNECT. The returned reader replays every consumed byte.
func inspectTunnel(rd io.Reader, host string, policy Policy) (io.Reader, string) {
	raw, sni, kind := peekClientHello(rd)
	replay := io.MultiReader(bytes.NewReader(raw), rd)
	targetIP := net.ParseIP(host) != nil
	switch kind {
	case clientHelloPlaintext:
		if policy.AllowPlaintextConnect {
			return replay, ""
		}
		return replay, ReasonSNIRequired
	case clientHelloTLS:
		if targetIP {
			if sni == "" || policy.AllowPlaintextConnect {
				return replay, ""
			}
			sn, ok := normalizeHost(sni)
			if ok && sn == host {
				return replay, ""
			}
			return replay, ReasonSNIMismatch
		}
		if sni == "" {
			if policy.AllowPlaintextConnect {
				return replay, ""
			}
			return replay, ReasonSNIRequired
		}
		sn, ok := normalizeHost(sni)
		h, ok2 := normalizeHost(host)
		if !ok || !ok2 || sn != h {
			return replay, ReasonSNIMismatch
		}
		return replay, ""
	default:
		return replay, ReasonSNIRequired
	}
}

// peekClientHello consumes one TLS ClientHello (possibly split over several
// handshake records) from rd and returns the raw bytes read, the SNI hostname
// and the traffic classification.
func peekClientHello(rd io.Reader) (raw []byte, sni string, kind string) {
	need := func(n int) bool {
		for len(raw) < n {
			if len(raw) >= maxClientHelloBytes {
				return false
			}
			want := n - len(raw)
			if want > 4096 {
				want = 4096
			}
			if want > maxClientHelloBytes-len(raw) {
				want = maxClientHelloBytes - len(raw)
			}
			tmp := make([]byte, want)
			nn, err := rd.Read(tmp)
			raw = append(raw, tmp[:nn]...)
			if err != nil {
				return len(raw) >= n
			}
			if nn == 0 {
				return len(raw) >= n
			}
		}
		return true
	}
	if !need(1) {
		return raw, "", clientHelloInvalid
	}
	if raw[0] != 0x16 {
		return raw, "", clientHelloPlaintext
	}
	var hs []byte
	pos := 0
	for {
		if !need(pos + 5) {
			return raw, "", clientHelloInvalid
		}
		if raw[pos] != 0x16 {
			return raw, "", clientHelloInvalid
		}
		recLen := int(raw[pos+3])<<8 | int(raw[pos+4])
		if recLen <= 0 || recLen > 1<<14 || pos+5+recLen > maxClientHelloBytes {
			return raw, "", clientHelloInvalid
		}
		if !need(pos + 5 + recLen) {
			return raw, "", clientHelloInvalid
		}
		hs = append(hs, raw[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		if len(hs) < 4 {
			continue
		}
		if hs[0] != 0x01 {
			return raw, "", clientHelloInvalid
		}
		hLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if hLen <= 0 || 4+hLen > maxClientHelloBytes {
			return raw, "", clientHelloInvalid
		}
		if len(hs) >= 4+hLen {
			return raw, parseSNI(hs[4 : 4+hLen]), clientHelloTLS
		}
	}
}

// parseSNI extracts the server_name extension (host_name) from a ClientHello
// body (everything after the 4-byte handshake header).
func parseSNI(body []byte) string {
	if len(body) < 34 {
		return ""
	}
	pos := 34 // legacy_version(2) + random(32)
	if pos >= len(body) {
		return ""
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return ""
	}
	pos += sidLen
	if pos+2 > len(body) {
		return ""
	}
	csLen := int(body[pos])<<8 | int(body[pos+1])
	pos += 2
	if pos+csLen > len(body) {
		return ""
	}
	pos += csLen
	if pos >= len(body) {
		return ""
	}
	cmLen := int(body[pos])
	pos++
	if pos+cmLen > len(body) {
		return ""
	}
	pos += cmLen
	if pos+2 > len(body) {
		return ""
	}
	extLen := int(body[pos])<<8 | int(body[pos+1])
	pos += 2
	end := pos + extLen
	if end > len(body) {
		end = len(body)
	}
	for pos+4 <= end {
		typ := int(body[pos])<<8 | int(body[pos+1])
		l := int(body[pos+2])<<8 | int(body[pos+3])
		pos += 4
		if pos+l > end {
			return ""
		}
		if typ == 0 {
			ext := body[pos : pos+l]
			if len(ext) < 2 {
				return ""
			}
			listLen := int(ext[0])<<8 | int(ext[1])
			p := 2
			lim := 2 + listLen
			if lim > len(ext) {
				lim = len(ext)
			}
			for p+3 <= lim {
				nt := ext[p]
				nl := int(ext[p+1])<<8 | int(ext[p+2])
				p += 3
				if p+nl > lim {
					break
				}
				if nt == 0 {
					return string(ext[p : p+nl])
				}
				p += nl
			}
			return ""
		}
		pos += l
	}
	return ""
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
