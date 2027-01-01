# Airlock protocol reference (v0.1)

This document is the implementation-level contract for the control-plane
REST API, WebSocket exec, worker internal APIs, tokens, snapshots, guardrail
review and events. It is aligned with DESIGN.md §4.8 / §5 / Appendix B; where
the implementation and DESIGN text differ, the difference is called out in
"Implementation notes".

## 1. Conventions

- Base URL: `http://127.0.0.1:8080` for local dev (airlockd refuses plaintext
  non-loopback binds unless `--tls-cert`/`--tls-key` are provided).
- Auth: `Authorization: Bearer <api_key>` for `/v1/*`. API keys are stored
  hashed (sha256) with scopes: `sandbox:rw`, `policy:write`, `approval:write`,
  `audit:read`, `admin` (admin implies all).
- Every response includes `X-Request-Id` (echoed if supplied) and JSON error
  bodies `{code, message, request_id, details?}` using stable snake_case codes.
- JSON is UTF-8; unknown body fields are ignored except guardrail policy YAML
  which is strict (unknown keys rejected).
- All tenant-scoped resources are filtered by the authenticated key's tenant;
  cross-tenant access returns `404` (not `403`) to avoid existence leaks.

## 2. Public REST API (`/v1`)

| Method + path | Scope | Body / query | Response |
|---|---|---|---|
| `GET /healthz` | none | — | `{status:"ok", request_id}` |
| `GET /metrics` | `admin` (public only with `--metrics-public`) | — | Prometheus text format |
| `GET /v1/templates` | `sandbox:rw` | — | template rows (`name, version, manifest`) |
| `POST /v1/sandboxes` | `sandbox:rw` | `{template, ttl_seconds?, resources?, network?, env?, workdir?, tier?}` | `201 {id, state:"ready", exec_url, sandbox_token, expires_at, worker_id, template}` |
| `GET /v1/sandboxes` | `sandbox:rw` | `?state=&template=&limit=&cursor=` | `{sandboxes:[SandboxDetail], next_cursor?}` |
| `GET /v1/sandboxes/{id}` | `sandbox:rw` | — | `SandboxDetail` with usage totals |
| `DELETE /v1/sandboxes/{id}` | `sandbox:rw` | `?force=true` | `{id, state, exit_reason?}` (idempotent) |
| `POST /v1/sandboxes/{id}/token` | `sandbox:rw` | — | `{sandbox_token, expires_at, exec_url}` |
| `PUT /v1/sandboxes/{id}/files?path=` | `sandbox:rw` | raw bytes ≤16MiB, `X-File-Mode` octal | `{ok:true, path}` (proxied to worker) |
| `GET /v1/sandboxes/{id}/files?path=` | `sandbox:rw` | — | raw bytes |
| `GET /v1/sandboxes/{id}/files?list=1&path=` | `sandbox:rw` | — | `{path, entries:[{name,size,mode,is_dir}]}` |
| `POST /v1/sandboxes/{id}/snapshot` | `sandbox:rw` | `{name?}` | `201 {snapshot_id, snapshot}` |
| `GET /v1/snapshots` | `sandbox:rw` | `?include_deleted=1` or `?state=deleted` | `{snapshots:[Snapshot]}` |
| `DELETE /v1/snapshots/{id}` | `sandbox:rw` | `?force=true` | `Snapshot` (`deleting` or `deleted`) |
| `POST /v1/snapshots/{id}/fork` | `sandbox:rw` | `{count}` (1..10) | `201 [SandboxResponse...]` |
| `GET /v1/policies` | `sandbox:rw` | — | `{policy, digest, tenant_id}` |
| `PUT /v1/policies` | `policy:write` (admin for `?global=true`) | YAML/JSON policy | `{policy, digest, global}` |
| `GET /v1/approvals` | `approval:write` | `?status=pending\|approved\|denied\|consumed\|expired&limit=` | `{approvals:[Approval]}` |
| `POST /v1/approvals/{id}/decide` | `approval:write` | `{approve: bool, note?}` | `Approval`; `403 self_approval_forbidden` when distinct approver required and actor == requester; `409 approval_expired` / `approval_not_pending` |
| `GET /v1/audit` | `audit:read` | `?since_id=&sandbox_id=&kind=&limit=` | `{events:[AuditEvent], next_since_id}` |
| `GET /v1/decisions` | `audit:read` | `?sandbox_id=&limit=` | `{decisions:[Decision]}` |

### 2.1 Idempotent create

`POST /v1/sandboxes` accepts `Idempotency-Key`. First request stores a
`pending` key; concurrent duplicates return `409 idempotency_in_progress` with
`Retry-After: 1`; after success the stored response is replayed with the same
status. A pending key older than 30s is marked `expired` by `Reap` so the same
key can be retried after a CP crash.

### 2.2 Quotas

`POST /v1/sandboxes` and `POST /v1/snapshots/{id}/fork` check tenant quotas
(`max_sandboxes`, `max_vcpu_milli`, `max_memory_bytes`; snapshots also
`max_snapshots`, `max_snapshot_bytes`). Exceeding a quota returns `429
quota_exceeded` with `details.dimension/limit/used/reserved/requested` and
`Retry-After: 1`. Admission writes a `quota_reservations` row with a TTL
(default 30s) under a tenant advisory lock; the row is deleted on success or
failure and reaped if a CP crashes mid-operation.

### 2.3 Errors (stable codes)

`unauthorized`, `insufficient_scope`, `invalid_request`, `invalid_json`,
`invalid_cursor`, `invalid_content_type`, `request_too_large`,
`sandbox_not_found`, `sandbox_not_active`, `sandbox_state_conflict`,
`sandbox_failed`, `worker_unavailable`, `worker_create_failed`,
`worker_delete_failed`, `worker_snapshot_failed`, `snapshot_upload_failed`,
`snapshot_digest_mismatch`, `snapshot_manifest_failed`, `snapshot_not_found`,
`snapshot_not_active`, `snapshot_in_use`, `snapshot_layer_upload_failed`,
`snapshot_blob_missing`, `invalid_fork_count`, `fork_in_progress`,
`fork_create_failed`, `no_capacity` (503), `quota_exceeded` (429),
`invalid_policy`, `approval_not_found`, `approval_not_pending`,
`approval_expired`, `self_approval_forbidden`, `guardrail_denied`,
`approval_required`, `file_read_failed`, `file_write_failed`,
`file_too_large`, `internal_error`.

## 3. WebSocket exec

`GET <exec_url>` (returns `ws(s)://<worker>/v1/sandboxes/{id}/exec`) with
`Authorization: Bearer <sandbox_token>` or `?token=` (header preferred).
`exec_url` is worker-addressable from the client (CP may proxy in future).
The token must be `typ=sandbox`, have `exec` (or `sandbox:rw`) scope, match
the path sandbox id and tenant. Upgrades require HTTP 200; auth failures occur
before upgrade (`401`/`403`/`404`).

Client first frame (JSON):

```json
{"cmd":["bash","-lc","echo hi"],"cwd":"/workspace","env":{"A":"B"},
 "tty":false,"rows":24,"cols":80,"timeout_ms":30000}
```

Subsequent client frames: `{"type":"stdin","data":"..."}`,
`{"type":"resize","rows":24,"cols":80}`,
`{"type":"signal","signal":"SIGINT|SIGTERM|SIGKILL|..."}`.

Server frames:

- `{"type":"stdout","data":"..."}` / `{"type":"stderr","data":"..."}`
  (TTY merges stderr into stdout);
- `{"type":"error","code":"...","message":"...","approval_id?":"..."}`
  (e.g. `approval_required` with `approval_id`; `guardrail_denied`);
- terminal `{"type":"exit","reason":"exited|signaled|timeout|oom|killed|
  denied|start_error","exit_code":0,"signal":0,"usage":{"cpu_usec":...,
  "maxrss_bytes":...,"oom_killed":false,"truncated":false}}`.

Exec is at-most-once; clients decide retry semantics. Output is capped by the
worker `OutputLimitBytes` (1 MiB) with `truncated=true`. On timeout/cancel the
per-exec child cgroup is killed (`cgroup.kill`), including setsid descendants;
the session remains usable. Every completed exec is reported to CP and writes
`execs` (cmd preview ≤256 chars + sha256), `usage_daily`, `audit_events` and
metrics.

### 3.1 Guardrail review flow

Before starting the command the worker calls `POST /internal/review` with
`{tenant_id, sandbox_id, exec_id, cmd, cwd, tty, requester, env_digest,
referenced_file_digests, recent_commands}`. `requester` comes from the token
`sub` claim (`api:<keyid>`) or `sandbox:<id>`. Referenced files
(`python x.py`, `bash x.sh`, `node app.js`, resolved against effective cwd)
are read via the init file API (≤1 MiB) and hashed for TOCTOU binding.

- `allow`: proceed.
- `deny`: server sends an error frame (`guardrail_denied`) and `exit` with
  reason `denied`.
- `require_approval`: server sends `{type:"error", code:"approval_required",
  approval_id, message}` and closes; no command runs until a human with
  `approval:write` approves and the exact same argv/cwd/env/referenced files
  are retried. An approved record is consumed atomically once; the next
  retry requires a new approval.

## 4. Tokens

All tokens are compact Ed25519 JWTs signed by the CP (`alg=EdDSA`), verified
by workers using the CP public key received at registration/heartbeat.

- **Sandbox token** (`typ=sandbox`, `sub` optional requester, scopes `exec`,
  TTL 10m default): bound to tenant + sandbox_id; used for WS exec and worker
  file/snapshot-authenticated endpoints. Existing WS connections are not
  closed at token expiry; renew via `POST /v1/sandboxes/{id}/token`.
- **Internal token** (`typ=internal`, scope `internal`, TTL 1h): CP -> worker
  internal APIs (`/internal/sandboxes`, `/internal/sandboxes/{id}/snapshot`,
  `/internal/snapshot-layers/{digest}`); bound to `worker_id`.
- **Worker token** (`typ=worker`, scope `worker`, TTL 1h): worker -> CP
  `/internal/review`, `/internal/execs`, heartbeat/reconcile; worker refreshes
  it once on 401 via registration with its bootstrap token.

## 5. Worker internal API

All internal endpoints require `Authorization: Bearer <internal|worker token>`
and are never exposed publicly. Unknown JSON fields/oversized bodies are
rejected; limits: 1–4 MiB JSON, 16 MiB file API, snapshot archive stream.
The per-worker enrollment secret required to re-register an existing worker
id is stored in `--enrollment-secret-file` (default:
`<state-dir>/worker-enrollment.secret`). It must be on persistent storage
across restarts; if the secret is lost, remove the worker row on the control
plane to allow a fresh first registration with the bootstrap token.

| Endpoint | Direction | Semantics |
|---|---|---|
| `POST /internal/workers/register` | worker -> CP | Bootstrap token; first registration returns worker token + CP public key + a one-time `enrollment_secret`; re-registering an existing worker id requires that secret (stored 0600 under the worker state dir). Endpoint must be http(s) URL with host and no path/query/userinfo. |
| `POST /internal/workers/{id}/heartbeat` | worker -> CP | Renews leases in one batched UPDATE ... RETURNING; returns `renewed_sandbox_ids`; absent local ids are fenced/destroyed locally |
| `POST /internal/workers/{id}/reconcile` | worker -> CP | Worker reports local sandboxes with epochs, failures, and `cached_layers`; CP returns `desired`, `delete`, `create`, `delete_layers` |
| `POST /internal/review` | worker -> CP | Guardrail review (see §3.1); persists decision/audit/metrics and approval state |
| `POST /internal/execs` | worker -> CP | Persist exec record, usage_daily, audit (idempotent on exec id) |
| `POST /internal/egress/resolve` | worker -> CP | Resolve a sandbox's effective egress policy (tenant/global policy allowlist + remaining daily egress bytes); worker token must own the sandbox |
| `POST /internal/egress/events` | worker -> CP | Persist one proxy allow/deny event → `audit_events` (`egress_allowed`/`egress_denied`), `usage_daily.egress_bytes` and egress Prometheus metrics; tenant is derived from the sandbox row |
| `POST /internal/sandboxes` | CP -> worker | Create from spec (or cached snapshot digest); `epoch` fencing; idempotent for same epoch |
| `DELETE /internal/sandboxes/{id}?epoch=` | CP -> worker | Fenced destroy; stale epoch -> 409 |
| `POST /internal/sandboxes/{id}/snapshot` | CP -> worker | Freeze cgroup, syncfs upper, stream tar+zstd of upper; headers `X-Airlock-Snapshot-Digest`, `X-Airlock-Snapshot-Size`; unfreeze in defer |
| `HEAD /internal/snapshot-layers/{digest}` | CP -> worker | 200 if extracted layer cached, 404 otherwise |
| `PUT /internal/snapshot-layers/{digest}` | CP -> worker | Extract tar+zstd stream atomically into `layers/<digest>` (shared snapshot UID, preserved whiteout/xattrs) |
| `DELETE /internal/snapshot-layers/{digest}` | CP -> worker | Remove cached layer (GC) |
| `GET /internal/status` | CP/operator | Local sandboxes, warm stats, templates |

Worker file endpoints (authenticated with **sandbox token**):
`PUT /v1/sandboxes/{id}/files?path=` and `GET /v1/sandboxes/{id}/files?path=[&list=1]`.
Path normalization rejects `..`/NUL; absolute paths are pinned to the sandbox
root; open uses `RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS` (and
`RESOLVE_NO_SYMLINKS` when `FileNoSymlinks`/`--no-symlinks` is enabled).

## 6. Snapshot and fork

A snapshot archives only the sandbox overlay `upper/` directory:
`tar --xattrs --xattrs-include=* --acls --numeric-owner -C upper -cf - . | zstd`.
The archive is content-addressed (`blobs/sha256/<hex>`) in the CP BlobStore
and its manifest is stored at `snapshots/<tenant>/<snapshot_id>/manifest.json`.
Freeze uses cgroup v2 `cgroup.freeze=1` and waits for `cgroup.events frozen 1`;
the upper filesystem is `syncfs`'d before archiving; unfreeze runs on all
exit paths. Snapshots are filesystem-level only (no processes/memory).

Fork validates the snapshot is `active`, reserves quota for `count` sandboxes
(`kind='fork'`, default max 10 per request), selects one worker that fits all
`count` instances, inserts creating sandbox rows + leases + `snapshot_id` in
one transaction (DB trigger increments `snapshots.refcount`), uploads the
layer to the worker cache if absent (`HEAD`/`PUT /internal/snapshot-layers`),
then creates all sandboxes in parallel with `snapshot_digest`. Each fork has a
fresh loop disk (`disk/upper`, `disk/work`) and lower layers =
`[snapshot layer cache, template layers...]`. Concurrent forks of the same
snapshot are capped at 2 in flight per CP (`429 fork_in_progress`).

Deletion state machine: `active -> deleting -> deleted`; active/deleting
snapshots with `refcount > 0` reject fork (`409 snapshot_not_active`);
`DELETE` without `force=true` rejects active forks (`409 snapshot_in_use`).
GC notifies online workers to delete cached layers (offline workers purge via
reconcile `delete_layers`), deletes the manifest and upper blob if no other
snapshot references the digest, then marks `deleted`. Failures leave the
tombstone `deleting` for retry by `Reap` after `SnapshotGCGrace` (default 2s).
Sandbox terminal transitions (`stopped`/`failed`) and insertions maintain
refcount atomically via DB triggers.

## 7. Guardrail policy and decisions

Policy is strict YAML/JSON: `version: 1`; `defaults` (`network`, `tier`,
`llm_review{enabled,model,base_url,on_error,cache,timeout_ms}`,
`static_rules: builtin-v1`, `on_static_tags` for the 8 tags,
`approval_ttl`, `require_distinct_approver`, `allow_escalation`), ordered
`rules` (`argv0_in`, `command_contains_any`, `shell`, `tags_any` → action
`allow|deny|require_approval`), optional `egress`. Effective policy is tenant
active override > global active > built-in default.

Pipeline: static AST/text rules → default policy → optional LLM review
(OpenAI-compatible, strict JSON verdict, temperature 0, timeout 4s, one retry,
prompt-injection delimiters, fail-closed `on_error` = require_approval or deny,
cache only validated successes keyed by model/prompt version/argv/cwd/env
digest/tags/ref digests/recent commands/policy digest) → final action
`max(static, policy, llm)`. `hard_deny` reasons (metadata, destructive system
paths, fork bomb, reverse shell, privilege/mount/namespace escapes, credential
exfil) can never be lowered. Decisions are stored with source, decision,
reason, tags and exec link; metrics
`airlock_guardrail_decisions_total{decision,source}` (no tenant label).

Approval `cmd_hash = sha256(normalized argv + cwd + normalized env digest +
referenced file content digests)`. Replays with changed argv/cwd/env/referenced
file fail to match and create/require a new approval. `requested_by` is the
requester identity (`api:<keyid>`), `decided_by` is `api:<approver keyid>`;
`note`, times and audit (`approval_decided`, `approval_self_denied`,
`approval_expired`, `guardrail_decision`) are recorded.

## 8. Events and observability

- Audit kinds include `worker_registered`, `sandbox_requested`,
  `sandbox_created`, `sandbox_create_failed`, `sandbox_destroyed`,
  `worker_lost`, `guardrail_decision`, `policy_updated`,
  `snapshot_created`, `snapshot_delete_requested`, `snapshot_deleted`,
  `snapshot_fork_requested`, `approval_decided`, `approval_self_denied`,
  `approval_expired`, `exec_completed`, `egress_allowed`, `egress_denied`.
  `audit_events` is append-only (DB trigger rejects UPDATE/DELETE).
- Prometheus metrics are low-cardinality (never tenant-labelled): sandbox
  create total/seconds{mode}, exec total/duration, warm pool ready, worker
  heartbeat age, guardrail decisions{decision,source}, egress bytes/direction
  and denied{reason}, snapshot operations/bytes/fork seconds, GC actions.
- Tracing: `traceparent` propagates CP → worker → CP review/report spans,
  logged as structured `obs.LogSpan` JSON.

## 9. Implementation notes vs DESIGN

- BlobStore in v0.1 is the local filesystem implementation (`blobs/sha256/...`)
  under the CP blob dir; MinIO/S3 is not wired in compose (roadmap).
- Control-plane `/v1/sandboxes/{id}/exec:wait` is not implemented as a CP
  HTTP endpoint; MCP and agents use the worker WS exec client
  (`pkg/client.Exec`) directly.
- MCP exposes stdio (default) and SSE (`--transport sse --listen`); it has no
  approval tools by design.
- Snapshot extraction requires a state filesystem supporting char-device
  whiteouts and xattrs (`ext4`/`xfs`); the Docker test/quickstart setups mount
  a loop ext4 state directory and `scripts/setup-container.sh` reports support.
- Snapshot layers map container uid/gid 65536 to the worker
  `SnapshotUID` in every sandbox user namespace (see ADR 0003).
