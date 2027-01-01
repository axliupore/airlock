// Command e2e-agent is an autonomous end-to-end verification agent for Airlock.
//
// It plans and runs a suite of scenarios against a live Airlock deployment
// (control plane + privileged worker): the public REST API and Go SDK, WebSocket
// exec including interactive PTY/stdin/resize/signals, file API boundaries,
// resource limits, guardrails and human approvals (including four-eyes), network
// isolation and the egress proxy, tenant quotas and isolation, snapshot/fork
// isolation and GC, the MCP stdio server, audit/decisions/metrics, and a final
// leak check. Every assertion is recorded as a pass/fail check, resources are
// always cleaned up, and a JSON report can be written for later inspection.
//
// Environment:
//
//	AIRLOCK_URL (default http://127.0.0.1:8080)
//	AIRLOCK_API_KEY (required; admin/sandbox:rw/approval:write/audit:read)
//	AIRLOCK_APPROVER_API_KEY (optional; distinct approval:write key for four-eyes)
//	AIRLOCK_LIMITED_API_KEY   (optional; sandbox:rw-only key for scope checks)
//	AIRLOCK_OTHER_API_KEY     (optional; second-tenant key for isolation/quota)
//	AIRLOCK_MCP_BIN           (default bin/airlock-mcp)
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func scenarios() []Scenario {
	return []Scenario{
		{Name: "control_health_auth", Category: "control", Description: "health, authentication, scope enforcement, request validation and metrics auth", Run: scenControlHealthAuth},
		{Name: "policy_baseline", Category: "control", Description: "default guardrail/egress policy shape and digest", Run: scenPolicyBaseline},
		{Name: "sandbox_lifecycle", Category: "core", Description: "create/get/list/renew-token/exec/delete/idempotent-delete lifecycle", Run: scenSandboxLifecycle},
		{Name: "idempotent_create", Category: "core", Description: "Idempotency-Key replay deduplicates and re-mints tokens", Run: scenIdempotentCreate},
		{Name: "concurrent_sandboxes", Category: "core", Description: "8 parallel sandboxes create, execute and destroy independently", Run: scenConcurrentSandboxes},
		{Name: "file_api", Category: "core", Description: "text/binary/mode roundtrip, listing, traversal/symlink/size boundaries", Run: scenFileAPI},
		{Name: "exec_semantics", Category: "core", Description: "stdout/stderr, exit codes, env/cwd, timeout kill, output truncation", Run: scenExecSemantics},
		{Name: "pty_interactive", Category: "core", Description: "raw WS PTY stdin/resize/exit, invalid token rejection, signal delivery", Run: scenPTYInteractive},
		{Name: "resource_limits", Category: "core", Description: "memory OOM, timeout cleanup, pids limit, disk quota, session survives", Run: scenResourceLimits},
		{Name: "guardrail_denials", Category: "security", Description: "hard-deny and policy-deny commands blocked, audited and recorded as decisions", Run: scenGuardrailDenials},
		{Name: "approval_flow", Category: "security", Description: "approval_required, approve/deny, single-use, cmd_hash binding, four-eyes", Run: scenApprovalFlow},
		{Name: "network_none", Category: "security", Description: "default network=none: no route, loopback only, no proxy env", Run: scenNetworkNone},
		{Name: "network_proxy_egress", Category: "security", Description: "proxy mode: allowlist, SSRF/metadata denial, CONNECT denial, egress audit", Run: scenNetworkProxyEgress},
		{Name: "quota_tenant_isolation", Category: "security", Description: "tenant quota 429 and cross-tenant 404 isolation", Run: scenQuotaTenantIsolation},
		{Name: "snapshot_fork", Category: "snapshot", Description: "snapshot, fork isolation, refcount delete rules, GC, fork of deleted snapshot", Run: scenSnapshotFork},
		{Name: "ttl_expiry", Category: "core", Description: "TTL expiry reaps the sandbox and records the reason", Run: scenTTLExpiry},
		{Name: "mcp_stdio", Category: "mcp", Description: "drive airlock-mcp over stdio JSON-RPC through the full tool surface", Run: scenMCPStdio},
		{Name: "audit_observability", Category: "observability", Description: "audit event kinds/pagination, decisions endpoint, low-cardinality metrics", Run: scenAuditObservability},
		{Name: "leak_check", Category: "core", Description: "no active sandbox is left behind after the suite", Run: scenLeakCheck},

		// Commercial-grade coverage suite.
		{Name: "contract_validation", Category: "contract", Description: "API validation matrix, stable error codes, limits, pagination, internal auth, file boundaries", Run: scenContractValidation},
		{Name: "auth_scope_matrix", Category: "security", Description: "every route x key scope and cross-tenant isolation for all resources", Run: scenAuthScopeMatrix},
		{Name: "cli_flows", Category: "cli", Description: "operator CLI approval list/approve/deny flows and error exit codes", Run: scenCLIFlows},
		{Name: "guardrail_bypass_matrix", Category: "security", Description: "bypass variants for destructive/metadata/exfil/privilege commands plus policy layer", Run: scenGuardrailBypassMatrix},
		{Name: "egress_ssrf_matrix", Category: "security", Description: "allowlist confusion, SSRF/IPv6/encoded-IP/port/CONNECT matrix under deny and allow modes", Run: scenEgressSSRFMatrix},
		{Name: "approval_edge_cases", Category: "security", Description: "approval expiry, concurrent decide/consume races, cwd/env/sandbox binding, audit payloads", Run: scenApprovalEdgeCases},
		{Name: "concurrency_races", Category: "resilience", Description: "parallel exec, concurrent delete, delete vs exec, idempotent create race, token renew race, fork race", Run: scenConcurrencyRaces},
		{Name: "quota_dimensions", Category: "resilience", Description: "all quota dimensions: vcpu/memory/sandboxes/snapshot count+bytes/egress on t3, exec_per_min on t4", Run: scenQuotaDimensions},
		{Name: "snapshot_edges", Category: "snapshot", Description: "fork count validation, force delete with live forks, GC, snapshot after source deletion", Run: scenSnapshotEdges},
		{Name: "mcp_error_paths", Category: "mcp", Description: "MCP error contract, base64 file roundtrip, approval flow and invalid-key behavior", Run: scenMCPErrorPaths},
		{Name: "load_latency", Category: "performance", Description: "concurrent create/exec/delete workload with p50/p95/p99 latency and audit counts", Run: scenLoadLatency},
		{Name: "audit_metrics_correctness", Category: "observability", Description: "metric deltas, label hygiene, audit/decision payloads, filters and tenant scoping", Run: scenAuditMetricsCorrectness},
		{Name: "final_hygiene", Category: "core", Description: "no leaked sandboxes/snapshots, policies restored, worker healthy", Run: scenFinalHygiene},
	}
}

type Summary struct {
	TotalScenarios   int `json:"total_scenarios"`
	PassedScenarios  int `json:"passed_scenarios"`
	FailedScenarios  int `json:"failed_scenarios"`
	SkippedScenarios int `json:"skipped_scenarios"`
	TotalChecks      int `json:"total_checks"`
	PassedChecks     int `json:"passed_checks"`
	FailedChecks     int `json:"failed_checks"`
}

// Defect is one failed check, aggregated at the top level of the report.
type Defect struct {
	Scenario string `json:"scenario"`
	Category string `json:"category"`
	Check    string `json:"check"`
	Detail   string `json:"detail"`
}

// CategorySummary is the coverage matrix entry for one scenario category.
type CategorySummary struct {
	Scenarios    int `json:"scenarios"`
	Passed       int `json:"passed"`
	Failed       int `json:"failed"`
	Skipped      int `json:"skipped"`
	Checks       int `json:"checks"`
	PassedChecks int `json:"passed_checks"`
}

type Report struct {
	StartedAt  time.Time                  `json:"started_at"`
	DurationMS int64                      `json:"duration_ms"`
	BaseURL    string                     `json:"base_url"`
	Scenarios  []*ScenarioResult          `json:"scenarios"`
	Summary    Summary                    `json:"summary"`
	Categories map[string]CategorySummary `json:"categories,omitempty"`
	Defects    []Defect                   `json:"defects,omitempty"`
}

func filterScenarios(all []Scenario, only, skip string) []Scenario {
	match := func(list []string, sc Scenario) bool {
		for _, tok := range list {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if tok == sc.Name || tok == sc.Category {
				return true
			}
		}
		return false
	}
	split := func(s string) []string {
		if strings.TrimSpace(s) == "" {
			return nil
		}
		return strings.Split(s, ",")
	}
	onlyList, skipList := split(only), split(skip)
	var out []Scenario
	for _, sc := range all {
		if len(onlyList) > 0 && !match(onlyList, sc) {
			continue
		}
		if match(skipList, sc) {
			continue
		}
		out = append(out, sc)
	}
	return out
}

func main() {
	var (
		baseURL      = flag.String("url", envOr("AIRLOCK_URL", "http://127.0.0.1:8080"), "control plane base URL")
		apiKey       = flag.String("api-key", os.Getenv("AIRLOCK_API_KEY"), "API key (env AIRLOCK_API_KEY)")
		approverKey  = flag.String("approver-key", os.Getenv("AIRLOCK_APPROVER_API_KEY"), "distinct approval:write key for four-eyes (env AIRLOCK_APPROVER_API_KEY)")
		limitedKey   = flag.String("limited-key", os.Getenv("AIRLOCK_LIMITED_API_KEY"), "sandbox:rw-only key for scope checks (env AIRLOCK_LIMITED_API_KEY)")
		otherKey     = flag.String("other-key", os.Getenv("AIRLOCK_OTHER_API_KEY"), "second-tenant key for isolation/quota (env AIRLOCK_OTHER_API_KEY)")
		quotaKey     = flag.String("quota-key", os.Getenv("AIRLOCK_QUOTA_API_KEY"), "dedicated quota-test tenant key (env AIRLOCK_QUOTA_API_KEY)")
		execQuotaKey = flag.String("exec-quota-key", os.Getenv("AIRLOCK_EXEC_QUOTA_API_KEY"), "dedicated exec_per_min-test tenant key (env AIRLOCK_EXEC_QUOTA_API_KEY)")
		template     = flag.String("template", "python", "sandbox template")
		mcpBin       = flag.String("mcp-bin", envOr("AIRLOCK_MCP_BIN", "bin/airlock-mcp"), "path to the airlock-mcp binary")
		cliBin       = flag.String("cli-bin", envOr("AIRLOCK_CLI_BIN", "bin/airlock"), "path to the airlock CLI binary")
		outDir       = flag.String("out", "", "directory to write report.json")
		only         = flag.String("only", "", "comma-separated scenario names or categories to run")
		skip         = flag.String("skip", "", "comma-separated scenario names or categories to skip")
		timeout      = flag.Duration("timeout", 25*time.Minute, "overall suite timeout")
		list         = flag.Bool("list", false, "list scenarios and exit")
		verbose      = flag.Bool("v", false, "verbose (debug) logging")
	)
	flag.Parse()

	all := scenarios()
	if *list {
		for _, sc := range all {
			fmt.Printf("%-26s %-14s %s\n", sc.Name, sc.Category, sc.Description)
		}
		return
	}
	if *apiKey == "" {
		fmt.Fprintln(os.Stderr, "e2e-agent: AIRLOCK_API_KEY (or --api-key) is required")
		os.Exit(2)
	}
	selected := filterScenarios(all, *only, *skip)
	if len(selected) == 0 {
		fmt.Fprintln(os.Stderr, "e2e-agent: no scenarios selected")
		os.Exit(2)
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	agent := NewAgent(Config{
		BaseURL:      strings.TrimRight(*baseURL, "/"),
		APIKey:       *apiKey,
		ApproverKey:  *approverKey,
		LimitedKey:   *limitedKey,
		OtherKey:     *otherKey,
		QuotaKey:     *quotaKey,
		ExecQuotaKey: *execQuotaKey,
		Template:     *template,
		MCPBin:       *mcpBin,
		CLIBin:       *cliBin,
		OutDir:       *outDir,
	}, logger)

	fmt.Printf("Airlock E2E agent -> %s (template=%s, scenarios=%d)\n\n", agent.cfg.BaseURL, *template, len(selected))
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	report := &Report{StartedAt: started.UTC(), BaseURL: agent.cfg.BaseURL, Categories: map[string]CategorySummary{}}
	for _, sc := range selected {
		res := agent.runScenario(ctx, sc)
		report.Scenarios = append(report.Scenarios, res)
		passed, total := 0, len(res.Checks)
		for _, c := range res.Checks {
			if c.Passed {
				passed++
			} else {
				report.Defects = append(report.Defects, Defect{Scenario: res.Name, Category: res.Category, Check: c.Name, Detail: c.Detail})
			}
		}
		if res.Error != "" && len(res.Checks) == 0 && res.Status == "failed" {
			report.Defects = append(report.Defects, Defect{Scenario: res.Name, Category: res.Category, Check: "scenario_error", Detail: res.Error})
		}
		cat := report.Categories[res.Category]
		cat.Scenarios++
		cat.Checks += total
		cat.PassedChecks += passed
		switch res.Status {
		case "passed":
			cat.Passed++
			report.Summary.PassedScenarios++
		case "failed":
			cat.Failed++
			report.Summary.FailedScenarios++
		case "skipped":
			cat.Skipped++
			report.Summary.SkippedScenarios++
		}
		report.Categories[res.Category] = cat
		report.Summary.TotalScenarios++
		report.Summary.TotalChecks += total
		report.Summary.PassedChecks += passed
		report.Summary.FailedChecks += total - passed

		label := map[string]string{"passed": "PASS", "failed": "FAIL", "skipped": "SKIP"}[res.Status]
		fmt.Printf("[%s] %-24s %2d/%-2d checks  %6dms\n", label, res.Name, passed, total, res.DurationMS)
		if res.Status == "skipped" {
			fmt.Printf("       skipped: %s\n", res.Error)
		}
		if res.Status == "failed" {
			if res.Error != "" {
				fmt.Printf("       error: %s\n", res.Error)
			}
			for _, c := range res.Checks {
				if !c.Passed {
					fmt.Printf("       - %s: %s\n", c.Name, c.Detail)
				}
			}
		}
	}
	report.DurationMS = time.Since(started).Milliseconds()

	fmt.Printf("\nSummary: scenarios %d passed, %d failed, %d skipped; checks %d passed, %d failed; %dms\n",
		report.Summary.PassedScenarios, report.Summary.FailedScenarios, report.Summary.SkippedScenarios,
		report.Summary.PassedChecks, report.Summary.FailedChecks, report.DurationMS)
	if len(report.Defects) > 0 {
		fmt.Printf("Defects: %d\n", len(report.Defects))
		for _, d := range report.Defects {
			fmt.Printf("  - [%s] %s: %s (%s)\n", d.Scenario, d.Check, truncate(d.Detail, 160), d.Category)
		}
	}

	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "e2e-agent: create out dir:", err)
			os.Exit(1)
		}
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "e2e-agent: marshal report:", err)
			os.Exit(1)
		}
		reportPath := filepath.Join(*outDir, "report.json")
		if err := os.WriteFile(reportPath, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "e2e-agent: write report:", err)
			os.Exit(1)
		}
		fmt.Printf("Report: %s\n", reportPath)
	}
	if report.Summary.FailedScenarios > 0 || report.Summary.FailedChecks > 0 {
		os.Exit(1)
	}
}
