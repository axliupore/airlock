# Airlock demo scripts

All scripts require a running control plane + worker (`airlockd`, `airlock-worker`) and:

```bash
export AIRLOCK_URL=http://127.0.0.1:8080
export AIRLOCK_API_KEY=ak_...   # scopes: sandbox:rw, audit:read, approval:write
```

Optional LLM mode for the demo agent (OpenAI-compatible Chat Completions):

```bash
export AIRLOCK_LLM_BASE_URL=https://api.openai.com/v1
export AIRLOCK_LLM_API_KEY=sk-...
export AIRLOCK_LLM_MODEL=gpt-4o-mini
```

Without LLM env vars, `--demo data-analysis` runs a deterministic scripted path
using the same sandbox APIs (create/upload/exec/download) so the demo is
reproducible offline. `injection-block` and `approval-flow` are deterministic
attack/approval scenarios by design.

| Script | What it demonstrates | Output |
|---|---|---|
| `data-analysis.sh` | CSV upload → Python analysis → `chart.png` download | `out/data-analysis/chart.png`, `summary.txt` |
| `injection-block.sh` | Prompt-injected README tries to exfiltrate `~/.ssh/id_rsa` → guardrail denies → audit/decisions visible | `out/injection-block/result.json` |
| `approval-flow.sh` | `pip install` triggers `approval_required` → `airlock approvals approve <id> --note` → retry succeeds | `out/approval-flow/result.json` |
| `04-fork-parallel.sh` | Snapshot + fork 5 sandboxes sharing read-only lower with different params in parallel | `out/fork-parallel/result.json`, `fork-parallel.json` |
| `05-sdk-tour.sh` | Go SDK: create → write files → exec Python → read result → list files → renew token → exec again → destroy | `out/sdk-tour/result.json` |
| `06-resource-limits.sh` | Per-exec cgroup limits: memory OOM kill, timeout with group cleanup, pids limit, session survives | `out/resource-limits/result.json` |
| `07-mcp-stdio.sh` | `airlock-mcp` over stdio JSON-RPC: initialize → tools/list (8 tools, no approvals) → create/write/exec/read/list/destroy | `out/mcp-stdio/result.json` |
| `08-network-isolation.sh` | Default `none` network: no default route, no proxy env, public IP unreachable, loopback works | `out/network-isolation/result.json` |

Role separation: the default policy allows self-approval for the demo; set
`AIRLOCK_APPROVER_API_KEY` to a different key with `approval:write` scope to
exercise four-eye approval (`require_distinct_approver: true`).

Demos 05, 06 and 08 run the small Go programs under `examples/` with
`go run`, so they need the Go toolchain. Demo 07 requires `bin/airlock-mcp`
to be built first (`make build`, also done by `dev-up.sh`). All demos write
their evidence under `scripts/demo/out/<name>/`.
