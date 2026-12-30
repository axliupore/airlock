//go:build integration && linux

package worker

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/egress"
	"github.com/axliupore/airlock/internal/native/netns"
	rt "github.com/axliupore/airlock/pkg/runtime"
)

func TestNetworkNoneModeHasNoExternalRoute(t *testing.T) {
	m := newTestManager(t)
	sb := newTestSandbox(t, m, defaultTestRes())

	out := pyExec(t, sb, `import json, os, socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
lo_ok = True
s.close()
lines = open("/proc/net/route").read().splitlines()[1:]
defaults = [l for l in lines if l.split()[1] == "00000000"]
print(json.dumps({"lo": lo_ok, "defaults": len(defaults), "proxy": os.environ.get("HTTP_PROXY", "")}))
`)
	requireExit(t, out, rt.ExitExited, 0)
	if !strings.Contains(out.stdout, `"lo": true`) {
		t.Errorf("loopback not up: %q", out.stdout)
	}
	if !strings.Contains(out.stdout, `"defaults": 0`) {
		t.Errorf("none mode should have no default route: %q", out.stdout)
	}
	if !strings.Contains(out.stdout, `"proxy": ""`) {
		t.Errorf("none mode should not inject proxy env: %q", out.stdout)
	}
}

func TestNetworkProxyModeAllowlistSSRFDirectAndCleanup(t *testing.T) {
	requireIntegrationEnv(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not installed; nftables proxy guard unavailable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Backend HTTP server reached through the proxy's pinned dialer.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxy-ok:"+r.URL.Path)
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)

	// Proxy listens on 0.0.0.0:<ephemeral port> so sandbox veth traffic can reach it.
	proxyLn, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port
	rep := egress.NewMemoryReporter()
	var lastDialed atomic.Value
	proxy, err := egress.NewProxy(egress.Config{
		ListenAddr:         fmt.Sprintf("0.0.0.0:%d", proxyPort),
		AllowedClientCIDRs: []string{"10.215.0.0/24"},
		Resolver: egress.StaticResolver{Policy: egress.Policy{
			SandboxID: "sb_net", TenantID: "t_net",
			AllowHosts: []string{"allowed.test"}, AllowedPorts: []int{80, 443},
		}},
		LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
			if host == "allowed.test" {
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			}
			return nil, fmt.Errorf("unexpected lookup %q", host)
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			lastDialed.Store(addr)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", bu.Host)
		},
		Reporter:    rep,
		DialTimeout: 2 * time.Second,
		IdleTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = proxy.Serve(ctx, proxyLn) }()
	defer proxy.Close()

	m := newTestManager(t, func(c *Config) {
		c.NetworkCIDR = "10.215.0.0/24"
		c.ProxyPort = proxyPort
	})
	sbAny, err := m.Create(ctx, rt.Spec{
		ID: fmt.Sprintf("net-%d", os.Getpid()), Template: "python", Tier: rt.TierNative,
		Network: rt.NetworkSpec{Mode: rt.NetworkProxy}, Resources: defaultTestRes(),
	})
	if err != nil {
		if strings.Contains(err.Error(), "capability unavailable") || strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
			t.Skipf("netns/nftables unavailable in this environment: %v", err)
		}
		t.Fatalf("create proxy-mode sandbox: %v", err)
	}
	sb := sbAny.(*nativeSandbox)
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dcancel()
		_ = sb.Destroy(dctx)
	})
	att := sb.netAttach
	if att == nil {
		t.Fatal("proxy-mode sandbox has no netns attachment")
	}
	wantProxy := fmt.Sprintf("http://%s:%d", att.HostIP.String(), proxyPort)
	// Host veth exists and nft guard table is installed.
	if links, err := netns.ListAirlockLinks(); err != nil || !containsString(links, att.HostIf) {
		t.Fatalf("host veth %s missing (links=%v err=%v)", att.HostIf, links, err)
	}
	if !netns.NFTTableExists() {
		t.Fatal("nftables table inet airlock not installed")
	}

	// Proxy env injected (upper + lower case).
	envOut := pyExec(t, sb, `import json, os
print(json.dumps({k: os.environ.get(k, "") for k in ["HTTP_PROXY","HTTPS_PROXY","http_proxy","https_proxy","NO_PROXY","no_proxy"]}))`)
	requireExit(t, envOut, rt.ExitExited, 0)
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if !strings.Contains(envOut.stdout, fmt.Sprintf(`"%s": "%s"`, k, wantProxy)) {
			t.Errorf("env %s wrong: %s", k, envOut.stdout)
		}
	}

	// Allowlisted HTTP request through proxy succeeds.
	okOut := pyExec(t, sb, `import urllib.request
print(urllib.request.urlopen("http://allowed.test/hello", timeout=10).read().decode())`)
	requireExit(t, okOut, rt.ExitExited, 0)
	if strings.TrimSpace(okOut.stdout) != "proxy-ok:/hello" {
		t.Fatalf("proxy allow stdout=%q stderr=%q", okOut.stdout, okOut.stderr)
	}
	if got, _ := lastDialed.Load().(string); got != "93.184.216.34:80" {
		t.Errorf("proxy dialed %q, want pinned 93.184.216.34:80", got)
	}
	if up, down := rep.Bytes(); up <= 0 || down <= 0 {
		t.Errorf("egress bytes not metered: up=%d down=%d", up, down)
	}

	// Non-allowlisted host -> 403 not_allowlisted.
	denyOut := pyExec(t, sb, `import urllib.request, urllib.error
try:
    urllib.request.urlopen("http://evil.test/", timeout=10)
    print("UNEXPECTED")
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode().strip(), e.headers.get("X-Airlock-Reason"))
`)
	requireExit(t, denyOut, rt.ExitExited, 0)
	if strings.TrimSpace(denyOut.stdout) != "403 not_allowlisted not_allowlisted" {
		t.Errorf("non-allowlisted proxy result=%q", denyOut.stdout)
	}
	if rep.Denied(egress.ReasonNotAllowlisted) == 0 {
		t.Errorf("missing not_allowlisted audit event")
	}

	// Metadata IP via proxy -> 403 metadata_ip.
	metaOut := pyExec(t, sb, `import urllib.request, urllib.error
try:
    urllib.request.urlopen("http://169.254.169.254/latest/meta-data/", timeout=10)
    print("UNEXPECTED")
except urllib.error.HTTPError as e:
    print(e.code, e.headers.get("X-Airlock-Reason"))
`)
	requireExit(t, metaOut, rt.ExitExited, 0)
	if strings.TrimSpace(metaOut.stdout) != "403 metadata_ip" {
		t.Errorf("metadata proxy result=%q", metaOut.stdout)
	}
	if rep.Denied(egress.ReasonMetadataIP) == 0 {
		t.Errorf("missing metadata_ip audit event")
	}

	// Direct public IP from inside the sandbox fails (no ip_forward + nft drop).
	directOut := pyExec(t, sb, `import socket
s = socket.socket()
s.settimeout(1.5)
try:
    s.connect(("93.184.216.34", 80))
    print("CONNECTED")
except OSError as e:
    print("blocked", type(e).__name__)
`)
	requireExit(t, directOut, rt.ExitExited, 0)
	if strings.Contains(directOut.stdout, "CONNECTED") {
		t.Fatalf("direct public IP connection unexpectedly succeeded: %q", directOut.stdout)
	}
	if !strings.Contains(directOut.stdout, "blocked") {
		t.Errorf("direct connect output=%q", directOut.stdout)
	}

	// Destroy cleans up veth, nft table and IPAM.
	hostIf := att.HostIf
	dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := sb.Destroy(dctx); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	dcancel()
	if links, _ := netns.ListAirlockLinks(); containsString(links, hostIf) || containsString(links, att.PeerIf) {
		t.Errorf("veth links remain after destroy: %v", links)
	}
	if m.net.UsedIPAM() != 0 {
		t.Errorf("IPAM InUse=%d after destroy, want 0", m.net.UsedIPAM())
	}
	if netns.NFTTableExists() {
		t.Errorf("nftables table remains after last proxy sandbox destroyed")
	}
	if exists, _ := netlinkLinkExists(hostIf); exists {
		t.Errorf("host link %s still exists", hostIf)
	}
}

func netlinkLinkExists(name string) (bool, error) {
	links, err := netns.ListAirlockLinks()
	if err != nil {
		return false, err
	}
	return containsString(links, name), nil
}
