// Command egress-proxy runs a standalone static-allowlist HTTP/HTTPS CONNECT
// egress proxy. The worker embeds a policy-aware proxy by default (per-tenant
// allowlist/quotas resolved from the control plane, with audit/usage/metrics
// reporting); use this binary only when the worker is started with
// --embedded-egress-proxy=false or for other static allowlist deployments.
// This standalone binary applies its CLI --allow-hosts list and logs events to
// stderr; it does not consult control-plane policies or write audit rows.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/axliupore/airlock/internal/egress"
)

type slogReporter struct{ logger *slog.Logger }

func (r slogReporter) Report(ctx context.Context, ev egress.Event) {
	attrs := []any{
		"allowed", ev.Allowed, "host", ev.Host, "port", ev.Port, "method", ev.Method,
		"bytes_up", ev.BytesUp, "bytes_down", ev.BytesDown,
		"duration_ms", float64(ev.Duration.Microseconds()) / 1000.0,
	}
	if ev.Reason != "" {
		attrs = append(attrs, "reason", ev.Reason)
	}
	if ev.SandboxID != "" {
		attrs = append(attrs, "sandbox_id", ev.SandboxID, "tenant_id", ev.TenantID)
	}
	r.logger.Info("egress_event", attrs...)
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	var (
		listen      = flag.String("listen", "0.0.0.0:3128", "listen address (must be reachable from sandbox veths, not 127.0.0.1)")
		cidrs       = flag.String("allowed-client-cidrs", "", "comma-separated client CIDRs allowed to use the proxy; must match the worker's --network-cidr (required unless --dev-allow-loopback)")
		devLoopback = flag.Bool("dev-allow-loopback", false, "allow loopback clients (local testing only)")
		allowHosts  = flag.String("allow-hosts", "pypi.org,files.pythonhosted.org,pypi.python.org", "comma-separated domain allowlist")
		ports       = flag.String("allowed-ports", "80,443", "comma-separated allowed target ports")
		maxBytes    = flag.Int64("max-bytes", 0, "per-sandbox byte quota (0 = unlimited; negative = already exhausted)")
		maxConns    = flag.Int("max-conns", 16, "per-sandbox concurrent connection limit")
		timeoutMS   = flag.Int("timeout-ms", 10000, "dial timeout in ms")
		idleMS      = flag.Int("idle-timeout-ms", 60000, "idle timeout in ms")
	)
	flag.Parse()
	portList := []int{}
	for _, s := range splitCSV(*ports) {
		v, err := strconv.Atoi(s)
		if err != nil || v < 1 || v > 65535 {
			fmt.Fprintf(os.Stderr, "egress-proxy: invalid port %q\n", s)
			os.Exit(2)
		}
		portList = append(portList, v)
	}
	policy := egress.Policy{
		AllowHosts: splitCSV(*allowHosts), AllowedPorts: portList,
		MaxBytes: *maxBytes, MaxConns: *maxConns,
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	proxy, err := egress.NewProxy(egress.Config{
		ListenAddr: *listen, AllowedClientCIDRs: splitCSV(*cidrs), DevAllowLoopback: *devLoopback,
		Resolver: egress.StaticResolver{Policy: policy}, Reporter: slogReporter{logger: logger},
		DialTimeout: time.Duration(*timeoutMS) * time.Millisecond,
		IdleTimeout: time.Duration(*idleMS) * time.Millisecond,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "egress-proxy: %v\n", err)
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "egress-proxy: listen: %v\n", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger.Info("egress_proxy_listening", "addr", ln.Addr().String(), "allowed_cidrs", splitCSV(*cidrs), "allow_hosts", policy.AllowHosts)
	if err := proxy.Serve(ctx, ln); err != nil {
		fmt.Fprintf(os.Stderr, "egress-proxy: serve: %v\n", err)
		os.Exit(1)
	}
}
