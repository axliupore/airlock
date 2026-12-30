//go:build linux

package worker

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/axliupore/airlock/internal/egress"
)

// controlEgressResolver maps a connecting sandbox IP to a sandbox id through
// the worker's live netns attachments, then resolves policy at the control
// plane (which owns tenant policies, quotas and usage accounting).
type controlEgressResolver struct {
	mgr   *Manager
	agent *Agent
}

func (r controlEgressResolver) Resolve(ctx context.Context, clientIP net.IP) (egress.Policy, error) {
	sandboxID, ok := r.mgr.SandboxIDByIP(clientIP)
	if !ok {
		return egress.Policy{}, fmt.Errorf("egress: no active sandbox for client ip %s", clientIP)
	}
	return r.agent.EgressPolicy(ctx, sandboxID)
}

// controlEgressReporter forwards proxy events to CP, which writes
// audit_events/usage_daily and Prometheus metrics.
type controlEgressReporter struct {
	agent   *Agent
	logger  *slog.Logger
	timeout time.Duration
}

func (r controlEgressReporter) Report(ctx context.Context, ev egress.Event) {
	if r.agent == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.timeout)
	defer cancel()
	if err := r.agent.ReportEgressEvent(rctx, ev); err != nil && r.logger != nil {
		r.logger.Warn("egress_event_report_failed",
			"error", err.Error(), "sandbox_id", ev.SandboxID, "host", ev.Host,
			"allowed", ev.Allowed, "reason", ev.Reason)
	}
}

// StartEmbeddedEgressProxy starts the HTTP/HTTPS egress proxy inside the
// worker process. Per-sandbox policy comes from CP via the authenticated
// worker agent, and every proxy event is reported back for audit/metering.
// The listener is closed when ctx is cancelled.
func StartEmbeddedEgressProxy(ctx context.Context, mgr *Manager, agent *Agent, listenAddr string, logger *slog.Logger) (*egress.Proxy, error) {
	if mgr == nil || agent == nil {
		return nil, fmt.Errorf("worker: embedded egress proxy requires manager and agent")
	}
	proxy, err := egress.NewProxy(egress.Config{
		ListenAddr:         listenAddr,
		AllowedClientCIDRs: []string{mgr.NetworkCIDR()},
		Resolver:           controlEgressResolver{mgr: mgr, agent: agent},
		Reporter:           controlEgressReporter{agent: agent, logger: logger, timeout: 5 * time.Second},
		DialTimeout:        10 * time.Second,
		IdleTimeout:        60 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("worker: embedded egress proxy listen %s: %w", listenAddr, err)
	}
	if logger != nil {
		logger.Info("egress_proxy_listening",
			"addr", ln.Addr().String(), "mode", "embedded",
			"allowed_client_cidr", mgr.NetworkCIDR())
	}
	go func() {
		if err := proxy.Serve(ctx, ln); err != nil && logger != nil {
			logger.Error("egress_proxy_stopped", "error", err.Error())
		}
	}()
	return proxy, nil
}
