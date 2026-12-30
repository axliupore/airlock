//go:build integration && linux

package worker

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/axliupore/airlock/internal/egress"
	"github.com/axliupore/airlock/internal/native/netns"
	rt "github.com/axliupore/airlock/pkg/runtime"
)

// TestChaosWorkerHelper is a helper subprocess for TestChaosWorkerKillAndGC.
func TestChaosWorkerHelper(t *testing.T) {
	if os.Getenv("AIRLOCK_CHAOS_HELPER") != "1" {
		t.Skip("helper process only")
	}
	stateDir := os.Getenv("AIRLOCK_CHAOS_STATE")
	cgroupRoot := os.Getenv("AIRLOCK_CHAOS_CGROUP")
	workerName := os.Getenv("AIRLOCK_CHAOS_WORKER")
	ready := os.Getenv("AIRLOCK_CHAOS_READY")
	tmpl, err := LoadTemplateDir(os.Getenv("AIRLOCK_TEST_TEMPLATE"))
	if err != nil {
		t.Fatalf("helper load template: %v", err)
	}
	m, err := NewManager(Config{
		StateDir: stateDir, CgroupRoot: cgroupRoot, WorkerName: workerName,
		InitBinary: os.Getenv("AIRLOCK_TEST_BINARY"), TemplatesDir: filepath.Dir(os.Getenv("AIRLOCK_TEST_TEMPLATE")),
		UIDBase: 100000, UIDSlots: 16, DiskMode: DiskModeLoop, OverlayMode: OverlayModeInit,
		InitTimeout: 20 * time.Second, OutputLimitBytes: 1 << 20,
		ExtraTemplates: map[string]*Template{"python": tmpl},
		NetworkCIDR:    "10.241.0.0/24", ProxyPort: 31994,
	})
	if err != nil {
		t.Fatalf("helper NewManager: %v", err)
	}
	sb, err := m.Create(context.Background(), rt.Spec{
		ID: "chaos-kill-sb", Template: "python", Tier: rt.TierNative,
		Network: rt.NetworkSpec{Mode: rt.NetworkProxy}, Resources: defaultTestRes(),
	})
	if err != nil {
		t.Fatalf("helper create sandbox: %v", err)
	}
	_ = sb
	if err := os.WriteFile(ready, []byte(sb.ID()), 0o644); err != nil {
		t.Fatalf("helper ready file: %v", err)
	}
	select {} // wait to be SIGKILLed by parent
}

func TestChaosWorkerKillAndRestartGC(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not installed; skipping worker kill/veth GC chaos test")
	}
	requireIntegrationEnv(t)
	base := os.Getenv("AIRLOCK_TEST_STATE_BASE")
	if base == "" {
		base = "/tmp"
	}
	stateDir, err := os.MkdirTemp(base, fmt.Sprintf("airlock-chaos-state-%d-", os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(stateDir, 0o755)
	t.Cleanup(func() { _ = os.RemoveAll(stateDir) })
	cgroupRoot := fmt.Sprintf("/sys/fs/cgroup/airlock-chaos-%d.slice", os.Getpid())
	workerName := "chaos-worker"
	t.Cleanup(func() { _ = os.RemoveAll(cgroupRoot) })
	ready := filepath.Join(stateDir, "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestChaosWorkerHelper$", "-test.v")
	cmd.Env = append(os.Environ(),
		"AIRLOCK_CHAOS_HELPER=1",
		"AIRLOCK_CHAOS_STATE="+stateDir,
		"AIRLOCK_CHAOS_CGROUP="+cgroupRoot,
		"AIRLOCK_CHAOS_WORKER="+workerName,
		"AIRLOCK_CHAOS_READY="+ready,
		"AIRLOCK_TEST_TEMPLATE="+itTemplateDir,
		"AIRLOCK_TEST_BINARY="+itInitBinary,
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start worker helper: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	var sbID string
	for time.Now().Before(deadline) {
		if b, rerr := os.ReadFile(ready); rerr == nil && len(b) > 0 {
			sbID = strings.TrimSpace(string(b))
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if sbID == "" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("helper did not become ready; output:\n%s", out.String())
	}
	// Locate init host pid before killing the worker process.
	cgDir := filepath.Join(cgroupRoot, workerName, "sb-"+sbID)
	var initPID int
	procsFile := filepath.Join(cgDir, "init", "cgroup.procs")
	if b, rerr := os.ReadFile(procsFile); rerr == nil {
		fmt.Sscan(strings.TrimSpace(string(b)), &initPID)
	} else {
		// fallback: any pid in sb cgroup procs
		if b2, rerr2 := os.ReadFile(filepath.Join(cgDir, "cgroup.procs")); rerr2 == nil {
			fmt.Sscan(strings.TrimSpace(string(b2)), &initPID)
		}
	}
	// Simulate kill -9 worker.
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("kill worker helper: %v", err)
	}
	_ = cmd.Wait()
	// Residue exists before restart GC (worker had no graceful cleanup).
	if _, err := os.Stat(filepath.Join(stateDir, "sandboxes", sbID)); err != nil {
		t.Fatalf("expected residual sandbox dir after kill -9: %v\nhelper output:\n%s", err, out.String())
	}
	// Restart worker manager on same state/cgroup and run GC.
	tmpl := itTemplate
	mgr, err := NewManager(Config{
		StateDir: stateDir, CgroupRoot: cgroupRoot, WorkerName: workerName,
		InitBinary: itInitBinary, TemplatesDir: filepath.Dir(itTemplateDir),
		UIDBase: 100000, UIDSlots: 16, DiskMode: DiskModeLoop, OverlayMode: OverlayModeInit,
		InitTimeout: 20 * time.Second, OutputLimitBytes: 1 << 20,
		ExtraTemplates: map[string]*Template{"python": tmpl},
		NetworkCIDR:    "10.241.0.0/24", ProxyPort: 31994,
	})
	if err != nil {
		t.Fatalf("restart NewManager: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = mgr.Close(ctx)
	})
	ctx := context.Background()
	gcDeadline := time.Now().Add(10 * time.Second)
	for {
		_ = mgr.GC(ctx, func(string) bool { return false })
		_, dirErr := os.Stat(filepath.Join(stateDir, "sandboxes", sbID))
		cgEntries, _ := os.ReadDir(filepath.Join(cgroupRoot, workerName))
		links, _ := netns.ListAirlockLinks()
		pidsLeft := 0
		if initPID > 0 {
			if _, err := os.Stat(fmt.Sprintf("/proc/%d", initPID)); err == nil {
				pidsLeft++
			}
		}
		cgLeft := 0
		for _, e := range cgEntries {
			if strings.HasPrefix(e.Name(), "sb-") || strings.HasPrefix(e.Name(), "exec-") {
				cgLeft++
			}
		}
		if os.IsNotExist(dirErr) && cgLeft == 0 && len(links) == 0 && pidsLeft == 0 {
			break
		}
		if time.Now().After(gcDeadline) {
			t.Fatalf("GC did not converge: dirErr=%v cgroups=%d links=%v initPidLeft=%d", dirErr, cgLeft, links, pidsLeft)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestChaosProxyStopAndRestart(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not installed; skipping proxy chaos test")
	}
	requireIntegrationEnv(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxy-ok")
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	makeProxy := func(port int) (*egress.Proxy, string) {
		addr := "0.0.0.0:0"
		if port > 0 {
			addr = fmt.Sprintf("0.0.0.0:%d", port)
		}
		p, err := egress.NewProxy(egress.Config{
			ListenAddr:         addr,
			AllowedClientCIDRs: []string{"10.239.0.0/24"},
			Resolver: egress.StaticResolver{Policy: egress.Policy{
				SandboxID: "sb_proxy", TenantID: "t1", AllowHosts: []string{"allowed.test"}, AllowedPorts: []int{80, 443},
			}},
			LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", bu.Host)
			},
			Reporter: egress.NewMemoryReporter(),
		})
		if err != nil {
			t.Fatal(err)
		}
		a, err := p.Start(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, portStr, _ := net.SplitHostPort(a)
		var gotPort int
		fmt.Sscan(portStr, &gotPort)
		return p, fmt.Sprintf("%d", gotPort)
	}
	p1, portStr := makeProxy(0)
	var proxyPort int
	fmt.Sscan(portStr, &proxyPort)
	m := newTestManager(t, func(c *Config) {
		c.NetworkCIDR = "10.239.0.0/24"
		c.ProxyPort = proxyPort
	})
	sbAny, err := m.Create(context.Background(), rt.Spec{
		ID: fmt.Sprintf("chaos-proxy-%d", os.Getpid()), Template: "python", Tier: rt.TierNative,
		Network: rt.NetworkSpec{Mode: rt.NetworkProxy}, Resources: defaultTestRes(),
	})
	if err != nil {
		_ = p1.Close()
		t.Fatalf("create proxy sandbox: %v", err)
	}
	sb := sbAny.(*nativeSandbox)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = sb.Destroy(ctx)
	})
	fetchOK := func() bool {
		out := pyExec(t, sb, `import urllib.request
print(urllib.request.urlopen("http://allowed.test/x", timeout=5).read().decode())`)
		return out.exit.Code == 0 && strings.TrimSpace(out.stdout) == "proxy-ok"
	}
	if !fetchOK() {
		_ = p1.Close()
		t.Fatal("egress through proxy failed before proxy kill")
	}
	// Kill proxy: sandbox egress fails, but sandbox local execution stays healthy.
	_ = p1.Close()
	out := pyExec(t, sb, `import urllib.request, sys
try:
    urllib.request.urlopen("http://allowed.test/x", timeout=2)
    print("UNEXPECTED")
except Exception as e:
    print("blocked", type(e).__name__)
`)
	if strings.Contains(out.stdout, "UNEXPECTED") {
		t.Errorf("request unexpectedly succeeded after proxy kill: %q", out.stdout)
	}
	alive := shExec(t, sb, "echo local-still-works")
	requireExit(t, alive, rt.ExitExited, 0)
	if strings.TrimSpace(alive.stdout) != "local-still-works" {
		t.Errorf("local exec after proxy kill=%q", alive.stdout)
	}
	// Restart proxy on the same port: egress recovers without sandbox restart.
	p2, _ := makeProxy(proxyPort)
	defer p2.Close()
	if !fetchOK() {
		t.Fatal("egress did not recover after proxy restart")
	}
}
