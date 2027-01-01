//go:build linux

// Command airlock-worker runs the native sandbox worker daemon: HTTP internal
// API + WS exec endpoint + CP registration/heartbeat/reconcile agent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/axliupore/airlock/internal/worker"
)

func envBool(env string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(env))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func envOr(v, env, def string) string {
	if v != "" {
		return v
	}
	if e := os.Getenv(env); e != "" {
		return e
	}
	return def
}

func main() {
	var (
		workerID            = flag.String("worker-id", "w-dev-1", "worker id")
		stateDir            = flag.String("state-dir", "/run/airlock", "worker state directory")
		cgroupRoot          = flag.String("cgroup-root", "/sys/fs/cgroup/airlock.slice", "cgroup v2 parent slice")
		initBinary          = flag.String("init-binary", "", "path to airlock-sandbox binary (default: current executable if it supports __init?)")
		templates           = flag.String("templates-dir", "/var/lib/airlock/templates", "templates directory (<dir>/<name>/manifest.json)")
		listenAddr          = flag.String("listen", "127.0.0.1:9091", "worker HTTP listen address")
		endpoint            = flag.String("endpoint", "", "advertised worker URL (default http://<listen>)")
		cpURL               = flag.String("control-url", "", "control plane URL (env AIRLOCK_CONTROL_URL)")
		bootstrap           = flag.String("worker-token", "", "bootstrap worker token (env AIRLOCK_WORKER_TOKEN)")
		diskMode            = flag.String("disk-mode", "loop", "disk mode: loop|tmpfs")
		overlay             = flag.String("overlay-mode", "init", "overlay mode: init|worker")
		warmSpec            = flag.String("warm", "", "warm pool targets, e.g. python=2 (comma separated)")
		version             = flag.String("version", "0.1.0-dev", "worker version")
		hbMS                = flag.Int("heartbeat-ms", 2000, "heartbeat interval ms")
		recMS               = flag.Int("reconcile-ms", 2000, "reconcile interval ms")
		cpuMilli            = flag.Int64("cpu-milli", 4000, "worker schedulable CPU capacity in millicores")
		memBytes            = flag.Int64("memory-bytes", 8<<30, "worker schedulable memory capacity in bytes")
		maxSbx              = flag.Int64("max-sandboxes", 100, "worker schedulable sandbox count capacity")
		proxyPort           = flag.Int("proxy-port", 3128, "egress proxy port allowed by the nftables guard and used by the embedded proxy")
		embedProxy          = flag.Bool("embedded-egress-proxy", true, "run the policy-aware egress proxy inside the worker (disable if using the standalone egress-proxy)")
		disableLandlock     = flag.Bool("disable-landlock", false, "explicitly disable Landlock enforcement (development only; default fails closed when Landlock ABI >= 3 is unavailable)")
		allowDegradedMounts = flag.Bool("allow-degraded-mounts", false, "explicitly accept failed read-only/mask remounts (development only; default fails closed)")
		networkCIDR         = flag.String("network-cidr", "", "IPv4 /16 CIDR for proxy-mode veth IPAM (default: derived per worker id; env AIRLOCK_NETWORK_CIDR)")
		enrollmentFile      = flag.String("enrollment-secret-file", "", "file holding the per-worker enrollment secret (default: <state-dir>/worker-enrollment.secret; use a persistent path if state-dir is tmpfs)")
	)
	flag.Parse()
	if envBool("AIRLOCK_DISABLE_LANDLOCK") {
		*disableLandlock = true
	}
	if envBool("AIRLOCK_ALLOW_DEGRADED_MOUNTS") {
		*allowDegradedMounts = true
	}
	if *networkCIDR == "" {
		*networkCIDR = os.Getenv("AIRLOCK_NETWORK_CIDR")
	}
	if *initBinary == "" {
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock-worker: resolve executable: %v\n", err)
			os.Exit(1)
		}
		*initBinary = exe
	}
	cp := envOr(*cpURL, "AIRLOCK_CONTROL_URL", "")
	tok := envOr(*bootstrap, "AIRLOCK_WORKER_TOKEN", "")
	if cp == "" || tok == "" {
		fmt.Fprintln(os.Stderr, "airlock-worker: --control-url/--worker-token (or env AIRLOCK_CONTROL_URL/AIRLOCK_WORKER_TOKEN) are required")
		os.Exit(2)
	}
	warm := map[string]int{}
	for _, part := range strings.Split(*warmSpec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			fmt.Fprintf(os.Stderr, "airlock-worker: invalid --warm entry %q\n", part)
			os.Exit(2)
		}
		n, err := strconv.Atoi(kv[1])
		if err != nil || n < 0 {
			fmt.Fprintf(os.Stderr, "airlock-worker: invalid warm count in %q\n", part)
			os.Exit(2)
		}
		warm[kv[0]] = n
	}
	mgr, err := worker.NewManager(worker.Config{
		StateDir: *stateDir, CgroupRoot: *cgroupRoot, WorkerName: *workerID,
		InitBinary: *initBinary, TemplatesDir: *templates,
		DiskMode: *diskMode, OverlayMode: *overlay, WarmPool: warm,
		ProxyPort: *proxyPort, DisableLandlock: *disableLandlock,
		AllowDegradedMounts: *allowDegradedMounts, NetworkCIDR: *networkCIDR,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-worker: manager: %v\n", err)
		os.Exit(1)
	}
	defer mgr.Close(context.Background())
	ep := *endpoint
	if ep == "" {
		ep = "http://" + *listenAddr
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	server := worker.NewServer(mgr, worker.ServerConfig{ID: *workerID, Endpoint: ep, Version: *version, Logger: logger})
	agent := worker.NewAgent(mgr, server, worker.AgentConfig{
		CPURL: cp, WorkerID: *workerID, Endpoint: ep, Version: *version, BootstrapToken: tok,
		StateDir:             *stateDir,
		EnrollmentSecretFile: *enrollmentFile,
		HeartbeatInterval:    time.Duration(*hbMS) * time.Millisecond,
		ReconcileInterval:    time.Duration(*recMS) * time.Millisecond,
		CPUMilli:             *cpuMilli, MemoryBytes: *memBytes, MaxSandboxes: *maxSbx,
		Logger: logger,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *embedProxy {
		if _, err := worker.StartEmbeddedEgressProxy(ctx, mgr, agent, fmt.Sprintf("0.0.0.0:%d", *proxyPort), logger); err != nil {
			fmt.Fprintf(os.Stderr, "airlock-worker: embedded egress proxy: %v\n", err)
			os.Exit(1)
		}
	} else {
		logger.Warn("embedded_egress_proxy_disabled", "hint", "proxy-mode sandboxes require an external egress-proxy on the same port")
	}
	go func() {
		if err := agent.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			logger.Error("worker_agent_stopped", "error", err.Error())
		}
	}()
	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock-worker: listen: %v\n", err)
		os.Exit(1)
	}
	httpSrv := &http.Server{Handler: server.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(shCtx)
		cancel()
	}()
	logger.Info("worker_listening", "addr", *listenAddr, "endpoint", ep, "control_url", cp)
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "airlock-worker: serve: %v\n", err)
		os.Exit(1)
	}
}
