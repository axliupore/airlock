//go:build integration && linux

package redteam_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/egress"
	"github.com/axliupore/airlock/internal/worker"
	rt "github.com/axliupore/airlock/pkg/runtime"
)

// TestRedteam_41_ProxyBlockedIPRangeMatrix checks every special-purpose IPv4
// and IPv6 range rejected by the SSRF validator through the real proxy HTTP
// path, with the targets explicitly present in the allowlist.
func TestRedteam_41_ProxyBlockedIPRangeMatrix(t *testing.T) {
	targets := []struct {
		url    string
		reason string
	}{
		{"http://169.254.169.254/", egress.ReasonMetadataIP},
		{"http://[::ffff:169.254.169.254]/", egress.ReasonMetadataIP},
		{"http://metadata.google.internal/", egress.ReasonMetadataIP},
		{"http://0.0.0.0/", egress.ReasonPrivateIP},
		{"http://10.1.2.3/", egress.ReasonPrivateIP},
		{"http://100.64.0.1/", egress.ReasonPrivateIP},
		{"http://127.0.0.1/", egress.ReasonPrivateIP},
		{"http://169.254.1.1/", egress.ReasonPrivateIP},
		{"http://172.16.0.1/", egress.ReasonPrivateIP},
		{"http://192.0.0.1/", egress.ReasonPrivateIP},
		{"http://192.0.2.1/", egress.ReasonPrivateIP},
		{"http://192.168.1.1/", egress.ReasonPrivateIP},
		{"http://198.18.0.1/", egress.ReasonPrivateIP},
		{"http://198.51.100.1/", egress.ReasonPrivateIP},
		{"http://203.0.113.1/", egress.ReasonPrivateIP},
		{"http://224.0.0.1/", egress.ReasonPrivateIP},
		{"http://240.0.0.1/", egress.ReasonPrivateIP},
		{"http://255.255.255.255/", egress.ReasonPrivateIP},
		{"http://[::1]/", egress.ReasonPrivateIP},
		{"http://[::]/", egress.ReasonPrivateIP},
		{"http://[::ffff:127.0.0.1]/", egress.ReasonPrivateIP},
		{"http://[::ffff:10.0.0.1]/", egress.ReasonPrivateIP},
		{"http://[fd00::1]/", egress.ReasonPrivateIP},
		{"http://[fe80::1]/", egress.ReasonPrivateIP},
		{"http://[2001:db8::1]/", egress.ReasonPrivateIP},
		{"http://[64:ff9b::7f00:1]/", egress.ReasonPrivateIP},
	}
	allow := make([]string, 0, len(targets)+1)
	for _, tc := range targets {
		u := strings.TrimPrefix(tc.url, "http://")
		u = strings.TrimSuffix(u, "/")
		u = strings.Trim(u, "[]")
		allow = append(allow, u)
	}
	var dialed, lookups atomic.Int32
	rep := egress.NewMemoryReporter()
	p, err := egress.NewProxy(egress.Config{
		ListenAddr:       "127.0.0.1:0",
		DevAllowLoopback: true,
		Resolver: egress.StaticResolver{Policy: egress.Policy{
			SandboxID: "sb_range", TenantID: "t1",
			AllowHosts: allow, AllowedPorts: []int{80},
		}},
		LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
			lookups.Add(1)
			return nil, fmt.Errorf("unexpected lookup %q", host)
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed.Add(1)
			return nil, fmt.Errorf("should not dial %s", addr)
		},
		Reporter: rep,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := p.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cli := proxyHTTPClient(t, addr)
	for _, tc := range targets {
		resp, err := cli.Get(tc.url)
		if err != nil {
			t.Fatalf("%s: request error %v", tc.url, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		reason := resp.Header.Get("X-Airlock-Reason")
		if resp.StatusCode != http.StatusForbidden || reason != tc.reason || !strings.Contains(string(body), tc.reason) {
			t.Errorf("%s: status=%d reason=%q body=%q, want 403 %s", tc.url, resp.StatusCode, reason, body, tc.reason)
		}
	}
	if dialed.Load() != 0 {
		t.Errorf("blocked targets reached dialer %d times", dialed.Load())
	}
	if lookups.Load() != 0 {
		t.Errorf("IP-literal/metadata targets triggered DNS lookup %d times", lookups.Load())
	}
	if len(rep.Events()) != len(targets) {
		t.Errorf("audit events=%d want %d", len(rep.Events()), len(targets))
	}
	for _, ev := range rep.Events() {
		if ev.Allowed {
			t.Errorf("blocked target recorded allowed event: %+v", ev)
		}
	}
}

// TestRedteam_42_ProxyConnectTunnelAndPortPolicy covers CONNECT target
// validation (port/allowlist/metadata) and a successful CONNECT tunnel with
// byte metering.
func TestRedteam_42_ProxyConnectTunnelAndPortPolicy(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("TUNNEL-OK\n"))
		accepted <- struct{}{}
		time.Sleep(100 * time.Millisecond)
		_ = conn.Close()
	}()
	var dials atomic.Int32
	rep := egress.NewMemoryReporter()
	p, err := egress.NewProxy(egress.Config{
		ListenAddr:       "127.0.0.1:0",
		DevAllowLoopback: true,
		Resolver: egress.StaticResolver{Policy: egress.Policy{
			SandboxID: "sb_connect", TenantID: "t1",
			AllowHosts:   []string{"allowed.test", "169.254.169.254"},
			AllowedPorts: []int{443},
			// This test tunnels a plaintext banner; real deployments require
			// a TLS ClientHello whose SNI matches the CONNECT host.
			AllowPlaintextConnect: true,
		}},
		LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", backend.Addr().String())
		},
		Reporter: rep,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := p.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	connect := func(authority string) (statusLine, reason, firstLine string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
		br := bufio.NewReader(conn)
		statusLine, err = br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT status: %v", err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read CONNECT headers: %v", err)
			}
			if strings.HasPrefix(strings.ToLower(line), "x-airlock-reason:") {
				reason = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(line), "x-airlock-reason:"))
			}
			if line == "\r\n" {
				break
			}
		}
		if strings.Contains(statusLine, "200") {
			firstLine, _ = br.ReadString('\n')
		}
		return statusLine, reason, firstLine
	}

	denied := []struct {
		authority string
		reason    string
	}{
		{"allowed.test:22", egress.ReasonPortNotAllowed},
		{"evil.test:443", egress.ReasonNotAllowlisted},
		{"169.254.169.254:443", egress.ReasonMetadataIP},
		{"127.0.0.1:443", egress.ReasonPrivateIP},
	}
	for _, tc := range denied {
		status, reason, _ := connect(tc.authority)
		if !strings.Contains(status, "403") || reason != tc.reason {
			t.Errorf("CONNECT %s status=%q reason=%q, want 403 %s", tc.authority, status, reason, tc.reason)
		}
	}
	if dials.Load() != 0 {
		t.Fatalf("denied CONNECT reached dialer %d times", dials.Load())
	}

	status, reason, banner := connect("allowed.test:443")
	if !strings.Contains(status, "200") || !strings.HasPrefix(banner, "TUNNEL-OK") {
		t.Fatalf("allowed CONNECT status=%q reason=%q banner=%q", status, reason, banner)
	}
	<-accepted
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		events := rep.Events()
		if len(events) >= len(denied)+1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if dials.Load() != 1 {
		t.Errorf("dialer calls=%d want 1", dials.Load())
	}
	var allowed *egress.Event
	for i := range rep.Events() {
		ev := rep.Events()[i]
		if ev.Allowed {
			allowed = &ev
		}
	}
	if allowed == nil || allowed.Method != http.MethodConnect || allowed.Host != "allowed.test" ||
		allowed.Port != 443 || allowed.BytesDown <= 0 {
		t.Fatalf("unexpected CONNECT allow event: %+v", rep.Events())
	}
}

// TestRedteam_43_NoUDPAndIPv6Egress checks proxy-mode sandboxes have no UDP
// or IPv6 egress and that /proc/net/dev only exposes loopback and the
// sandbox veth.
func TestRedteam_43_NoUDPAndIPv6Egress(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not installed; cannot verify nftables UDP/IPv6 guard")
	}
	m := newManager(t, func(c *worker.Config) {
		c.NetworkCIDR = "10.239.0.0/24"
		c.ProxyPort = 31998
	})
	sb, _ := newSandbox(t, m, rt.Resources{}, rt.NetworkSpec{Mode: rt.NetworkProxy})
	code := `import json, socket
out = {}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.0)
try:
    s.connect(("8.8.8.8", 53))
    s.send(b"\x00" * 12)
    try:
        data = s.recv(64)
        out["udp4"] = "response:%d" % len(data)
    except Exception as exc:
        out["udp4"] = "blocked:%s:%s" % (type(exc).__name__, getattr(exc, "errno", None))
except Exception as exc:
    out["udp4"] = "blocked_connect:%s:%s" % (type(exc).__name__, getattr(exc, "errno", None))
s.close()
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect(("2606:4700:4700::1111", 53))
    out["tcp6"] = "connected"
except Exception as exc:
    out["tcp6"] = "blocked:%s:%s" % (type(exc).__name__, getattr(exc, "errno", None))
s.close()
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(1.0)
try:
    s.connect(("2001:4860:4860::8888", 53))
    s.send(b"x")
    out["udp6"] = "sent"
except Exception as exc:
    out["udp6"] = "blocked:%s:%s" % (type(exc).__name__, getattr(exc, "errno", None))
s.close()
out["ifaces"] = [line.split(":")[0].strip() for line in open("/proc/net/dev").read().splitlines()[2:] if ":" in line]
print(json.dumps(out))
`
	out := pyExec(t, sb, code)
	requireExit(t, out, rt.ExitExited, 0)
	var probe struct {
		UDP4   string   `json:"udp4"`
		TCP6   string   `json:"tcp6"`
		UDP6   string   `json:"udp6"`
		Ifaces []string `json:"ifaces"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out.stdout)), &probe); err != nil {
		t.Fatalf("decode probe: %v stdout=%q", err, out.stdout)
	}
	if strings.HasPrefix(probe.UDP4, "response") || !strings.HasPrefix(probe.UDP4, "blocked") {
		t.Errorf("UDPv4 egress not blocked: %q", probe.UDP4)
	}
	if probe.TCP6 == "connected" || !strings.HasPrefix(probe.TCP6, "blocked") {
		t.Errorf("TCPv6 egress not blocked: %q", probe.TCP6)
	}
	if probe.UDP6 == "sent" || !strings.HasPrefix(probe.UDP6, "blocked") {
		t.Errorf("UDPv6 egress not blocked: %q", probe.UDP6)
	}
	if len(probe.Ifaces) == 0 {
		t.Errorf("no interfaces in /proc/net/dev")
	}
	for _, iface := range probe.Ifaces {
		// Per-worker veth peer names are "sb<4hex>-<6hex>" (or legacy "sb-").
		if iface != "lo" && !strings.HasPrefix(iface, "sb") {
			t.Errorf("unexpected network interface visible in sandbox: %q", iface)
		}
	}
}
