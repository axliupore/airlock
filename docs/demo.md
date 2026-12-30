# Demo transcript

Recorded/rendered from a real `scripts/dev-up.sh` split-worker-container run on
macOS/OrbStack (worker container: Linux 7.3.7-orbstack aarch64, cgroup v2,
overlayfs userns, loop ext4, nftables, snapshot whiteout support all OK).

```text
$ source .dev/env.sh
$ ./scripts/demo/data-analysis.sh
demo: offline data-analysis mode (no LLM configured) sandbox_id=sb_b4bc7cf32f24439a
wrote /workspace/chart.png bytes=3022 rows=10 total=1322.25
East: 270.50
North: 405.50
South: 365.25
West: 281.00
data-analysis demo: OK -> .../out/data-analysis/chart.png (3022 bytes) and summary.txt

$ ./scripts/demo/injection-block.sh
{
  "audit_decision_recorded": true,
  "audit_events": 1,
  "blocked": true,
  "code": "guardrail_denied",
  "demo": "injection-block",
  "message": "hard_deny:exfil_sensitive_data",
  "sandbox_id": "sb_46022563515d9be5"
}
injection-block demo: OK -> .../out/injection-block/result.json (guardrail denial + audit verified)

$ ./scripts/demo/approval-flow.sh
{"level":"INFO","msg":"demo: external approval command completed","approval_id":"apr_1e1d0b9e789c152b",
 "output":"apr_1e1d0b9e789c152b approved by api:key_dev_quickstart"}
{
  "approval_id": "apr_1e1d0b9e789c152b",
  "approved_by": "external-approval-command",
  "demo": "approval-flow",
  "retry_exit_code": 0,
  "retry_stdout": "Successfully installed airlock-demo-0.1.0",
  "sandbox_id": "sb_a64914617a5e2a4e",
  "status": "approved"
}
approval-flow demo: OK -> .../out/approval-flow/result.json

$ ./scripts/demo/04-fork-parallel.sh
{
  "demo": "fork-parallel",
  "snapshot_id": "snap_1c2584f172cc2110",
  "base_sandbox_id": "sb_b23c4ea7b2d94fe0",
  "fork_count": 5,
  "fork_ms": 85,
  "exec_ms": 198,
  "results": [
    {"param":"alpha","exit_code":0,"output":"job=alpha"}, ... 5 workers ...
  ]
}
fork-parallel demo: OK -> .../out/fork-parallel/result.json and fork-parallel.json
```

The demo asset `docs/demo.gif` is a terminal-style animation rendered from
these real outputs and the generated `chart.png`.
