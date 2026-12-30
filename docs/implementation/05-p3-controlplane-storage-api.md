# 05 — P3 控制面一：存储、API、worker 注册（第 5 周）

对应 DESIGN.md：3.4–3.5、5.1、5.5、附录 D。

## 目标

建立控制面最小闭环：Postgres schema 与迁移、租户/API Key 鉴权、sandbox CRUD 与幂等键、worker 注册/心跳、内部创建/删除接口，让 API 能端到端创建和销毁沙箱。

## 范围

- 做：`airlockd` 骨架、DB schema 全量迁移、Auth/租户隔离、sandbox API、幂等、worker 注册/心跳、内部创建接口、基本单测。
- 不做：调度器、租约 fencing、WS exec、护栏、快照（后续步骤）。

## 前置

- 完成 04（worker 有冷创建能力）；本机或 compose 有 Postgres 16。

## 产物

```
cmd/airlockd/
internal/control/
├── api/          # HTTP 路由、错误体、X-Request-Id
├── auth/         # API Key → Tenant/Scope
├── store/        # pg 实现 + migrations
└── quota/        # tenant_quotas 读写（先做简单准入）
internal/store/
├── migrations/   # 001_init.up.sql / down.sql
└── blob/         # 本地目录实现（接口预留 MinIO）
internal/worker/  # register/heartbeat client
```

## 实施步骤

1. **数据库**
   - 按 DESIGN 3.4 建表：`tenants`、`api_keys`（key 只存哈希）、`templates`、`workers`、`sandboxes`、`execs`、`snapshots`、`policies`、`approvals`（含 `requested_by`、`consumed_at`）、`leases`、`decisions`、`tenant_quotas`、`quota_reservations`、`usage_daily`、`audit_events`、`idempotency_keys`（含 `state`：pending|done|expired）。
   - 迁移工具用 `golang-migrate` 或 `goose`；写 `down` 迁移便于测试重置。
   - 关键索引：`sandboxes(tenant_id,state)`、`sandboxes(worker_id,state)`、`leases(sandbox_id)`；audit 只 INSERT。
2. **API 基础**
   - `/v1` 路由、统一错误体 `{code,message,request_id}`、响应头 `X-Request-Id`。
   - 认证：`Authorization: Bearer <api_key>` → 哈希比对 → 注入 Tenant/Scopes；所有查询强制 `tenant_id`。
   - Scope：`sandbox:rw`、`approval:write`、`audit:read`、`admin`。
   - API 必须经 TLS 终止；开发模式允许 HTTP 仅绑定 `127.0.0.1`。
3. **Sandbox API**
   - `POST /v1/sandboxes`：校验模板/资源/网络/tier → 配额准入（事务内计算活跃 sandbox spec 求和 + 未过期 `quota_reservations`，`FOR UPDATE` 或 per-tenant 锁）→ 插入 reservation（带 `expires_at`）→ 选 worker（先用简单策略）→ 写 `sandboxes(state=creating)` + `leases(epoch=1)` → 调 worker `/internal/sandboxes` → 成功转正式用量/删 reservation 并更新 `ready`（失败立即释放 reservation），返回 `{id, exec_url, sandbox_token(先占位), expires_at}`。
   - `GET /{id}`、`GET /v1/sandboxes?state=&template=`（cursor 分页）、`DELETE /{id}?force=true`（幂等，带 epoch）。
   - `Idempotency-Key`：先插入 `idempotency_keys(state=pending)`，并发重复返回 `409 idempotency_in_progress` + `Retry-After`，完成后写响应并置 `done`，TTL 24h；`pending` 超过 30s 由后台 reaper 转 `expired` 允许原 key 重试（CP 崩溃自愈）。
4. **Worker 注册与心跳**
   - `POST /internal/workers/register {id,endpoint,version,capacity}`：用共享 `worker_token` 引导，注册后换短 TTL 内部 token（轮换逻辑先留接口）；生产 profile 默认启用 mTLS（worker 客户端证书），`worker_token` 仅 bootstrap。
   - `POST /internal/workers/{id}/heartbeat {usage,warm,sandbox_ids_with_epoch}`：更新 `last_heartbeat`；超过 6s 标 `offline`（本步只停调度，租约处理下一步）。
   - 内部 token 校验中间件；worker 调用全部带短期 token。
5. **存储辅助**
   - `BlobStore` 接口：`Put(ctx,key,io.Reader)(size,sha256,error)`、`Open/Delete/Stat`；**内容寻址** key 形如 `blobs/sha256/<hex>`（模板层/快照层共用，天然去重+校验）；先实现本地目录，预留 MinIO。
   - `templates` 读取与 `GET /v1/templates`。
6. **审计与单测**
   - `audit_events` 写入 helper（kinds：sandbox_created/destroyed/worker_lost 等）。
   - 单测：鉴权/租户隔离/幂等/配额超限 429/条件更新；集成测试用 testcontainers Postgres 或本地库。

## 验证

```bash
go test -race ./...
go test ./internal/control/... -tags=integration
# 端到端：POST /v1/sandboxes 返回 id → GET 看到 ready → DELETE 后状态 stopped
```

## 验收清单

- [x] 所有 DESIGN 3.4 表与迁移落地，`requested_by`、`consumed_at`、`quota_reservations`、`idempotency_keys.state` 存在。
- [x] 创建/列/查/删 sandbox 端到端通过；租户之间不可见对方资源。
- [x] 幂等键：串行重试返回同一响应；并发重复返回 409，不创建双实例；`pending` 超过 30s 自动转 `expired` 可重试（模拟 CP 中途崩溃）。
- [x] 配额超限返回 429 `quota_exceeded` 且带维度；并发 create/fork 不超卖，失败/超时的 `quota_reservations` 被释放。
- [x] worker 注册、心跳、`offline` 阈值生效。
- [x] `go test -race` 通过；错误体与 `X-Request-Id` 统一。

## 常见坑

- 创建沙箱不要在 DB 事务里同步调用 worker；事务写 sandbox+lease+reservation → 调 worker → 结果条件更新并转正/释放 reservation，超时靠后续 Reconcile 回收；不要在事务外先查后插 reservation（会超卖）。
- API Key 只存哈希，日志不打印 key/Authorization。
- 外部 API 与内部 API 路由分开；内部接口不能被公网暴露。
- `state` 等字段用条件更新，避免并发状态覆盖。
