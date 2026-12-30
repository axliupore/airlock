# ADR 0004: Guardrails, four-eye approvals, and MCP separation

- Status: Accepted (v0.1)

## Context

DESIGN 6.2–6.5 requires deterministic static rules, a strict tenant policy,
an optional fail-closed LLM risk reviewer, approval workflow with atomic
one-time consumption, and MCP without approval tools.

## Decision

- **Static layer** (`internal/guard/static`) parses shell via `mvdan.cc/sh/v3`
  and applies text regex heuristics for `python -c`/`node -e`; emits 8 risk
  tags and hard-deny reasons. Hard denies (`metadata`, `rm -rf /`, `mkfs`,
  `dd of=/dev`, fork bomb, reverse shell, `nsenter/unshare/mount/chroot/
  docker.sock`, credential+network exfil) are immutable.
- **Policy** (`internal/guard/policy`) is strict YAML/JSON with known fields,
  defaults matching Appendix C, deterministic matcher (`argv0_in`,
  `command_contains_any`, `shell`, `tags_any`), `on_static_tags`,
  `llm_review`, `approval_ttl`, `require_distinct_approver`.
- **LLM** (`internal/guard/llm`) calls OpenAI-compatible `/chat/completions`
  with strict JSON verdict validation, 4s timeout, one retry, prompt-injection
  resistant delimiters, fail-closed `on_error`, and a cache that stores only
  validated successes keyed by model/prompt/argv/cwd/env digest/static tags/
  referenced file digests/recent commands hash/policy digest. Final action is
  `max(static, policy, llm)`; LLM only raises risk.
- **Approval binding**: `cmd_hash = sha256(argv, cwd, envDigest, referenced
  file digests)`. Worker computes referenced file digests (≤1 MiB, resolved
  relative to cwd) via the init file API and passes requester identity from
  the token subject (`api:<keyid>`). `ReviewExec` consumes an approved,
  unexpired, unconsumed approval atomically in a single transaction
  (`FOR UPDATE SKIP LOCKED` CTE `UPDATE ... RETURNING`), otherwise creates or
  reuses a pending approval; replays require a new approval.
- **Approvals** use `approval:write` scope; `require_distinct_approver`
  returns `403 self_approval_forbidden`. Default policy allows self-approval
  for local demos; role separation is documented. Expiry is enforced on
  decide (409 `approval_expired`) and by `Reap`.
- **MCP** exposes only the 8 sandbox tools; approval decide/list is not
  exposed. CLI `airlock approvals ls/approve/deny` and REST API are operator
  surfaces.

## Consequences

- Guardrails are risk signals, not a security boundary (mechanism layers
  remain authoritative). Evidence: `docs/guardrail-eval.md` (deterministic
  pipeline: malicious miss 4/150 = 2.7% [1.0, 6.7], benign FPR 2/100 = 2.0%
  [0.6, 7.0], injection bypass 0/20 [0.0, 16.1]).
- Residual gaps: no semantic file-content review; interpreter-defined
  persistence and variable-concatenated commands evade static rules (see
  eval report); LLM reviewer can fail or be wrong but fails closed.
- Referenced-file digests cover directly referenced scripts (`python x.py`,
  `bash x.sh`); dynamically resolved imports/arguments are residual risk.
