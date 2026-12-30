# 06 — P3 控制面二：调度、租约、Reconcile、WS exec（第 6 周）

对应 DESIGN.md：5.1–5.4、5.6、3.2、附录 D。

## 目标

补齐控制面核心机制：暖池优先调度、租约 + epoch fencing、Reconcile、配额；并打通客户端通过短期 `sandbox_token` 直连 worker 的 WS exec 全链路，带基本可观测性。

## 范围

- 做：调度打分、租约续约/过期、fencing、Reconcile、WS exec + token 续签、exec 记录与指标、护栏 review 占位（默认 allow）。
- 不做：网络 egress（下一步）、真实护栏规则、快照。

## 前置

- 完成 05；worker 能冷创建/销毁并跑多 exec。

## 产物

```
internal/control/
├── scheduler/    # 过滤 + 打分 + 暖池优先
├── lease/        # 续约/过期/fencing 事务
├── reconcile/    # worker 2s / CP 5s 循环
└── execsvc/      # WS 代理/直连与 review 调用
internal/worker/  # token 验签（Ed25519 公钥）、WS exec handler、reconcile 上报
internal/obs/     # Prometheus 指标 + OTel 基础
```

## 实施步骤

1. **令牌体系**
   - CP 持有 Ed25519 私钥签发 `sandbox_token`（tenant、sandbox_id、scopes、exp 5–15 分钟）；worker 只持公钥验签（支持通过注册接口获取/轮换）。
   - 新增 `POST /v1/sandboxes/{id}/token` 续签；已建立 WS 不因 token 过期断开。
   - `exec_url` 返回 worker 对客户端可达地址；私有网络下由 CP 可选反代。
2. **调度器**
   - 过滤：worker online、容量满足、模板已缓存或可拉取。
   - 打分：`1000*has_warm_ready + 100*normalized_free_capacity - running_sandboxes*5`。
   - 无候选返回 429/503 `no_capacity` + `Retry-After`；MVP 无等待队列。
3. **租约与 fencing**
   - 创建/转移：epoch 递增；`leases(sandbox_id UNIQUE, worker_id, epoch, expires_at, renewed_at)` 是 epoch 唯一数据源。
   - worker 心跳里**一个事务/一条批量 SQL** 续约全部租约：`UPDATE leases SET expires_at=now()+15s, renewed_at=now() FROM unnest($1::text[], $2::bigint[]) AS t(sandbox_id, epoch) WHERE leases.sandbox_id=t.sandbox_id AND leases.worker_id=$3 AND leases.epoch=t.epoch RETURNING leases.sandbox_id`；未出现在 RETURNING 里的（被删/epoch 变更）→ worker 自行销毁该沙箱。
   - 租约过期（>15s）：CP 同一事务删除/递增租约 + 标 `stopped(reason=worker_lost)` + 释放配额；旧 epoch 上报被拒。
   - 销毁指令带 epoch，worker 执行前校验。
4. **Reconcile**
   - worker 每 2s 上报 `{sandbox_id: epoch, actual_state}`，接收 CP 期望集合（应存在/应删除）；本地多出则销毁，缺失且 creating+epoch 匹配时上报失败/重试；清扫残留 cgroup/veth/目录。
   - CP 每 5s：`creating > 10s` → failed + 释放配额；过期租约按 3 处理；`expires_at < now()` 触发销毁；回收过期 `quota_reservations`（create/fork 失败或超时）；把超过 30s 的 `idempotency_keys(state=pending)` 转 `expired`。
5. **WS exec**
   - 客户端凭 `sandbox_token` 连 worker `WS /v1/sandboxes/{id}/exec`；首帧 JSON `{cmd,cwd,env,tty,rows,cols,timeout_ms}`。
   - 双向帧：stdin/resize/signal ↔ stdout/stderr/exit/error；WS exit 按 DESIGN 5.1 契约 `{type:"exit", reason, exit_code, signal, usage:{cpu_usec, maxrss_bytes, oom_killed, truncated}}`，与 init 4.8 `exec_exit` 字段一一映射（`exit_code`、`usage` 对象一致）。
   - 每 exec 写 `execs`（cmd_preview 截断/哈希、decision_id 占位）、审计与 `usage_daily`；worker 校验 token 后调 CP review 接口（本步固定 allow）。
   - 每个 exec 由 worker 创建 `sb-<id>/exec-<exec_id>/` 子 cgroup（写入低于会话上限的单 exec `memory.max` 并设 `memory.oom.group=1`）：收到 init 的 `exec_started` 后按 `/proc/<init_host_pid>/task/*/children` + `NSpid` 最后一项解析 host pid（`CONFIG_PROC_CHILDREN` 缺失时回退扫描 `/proc/*/status` 的 `PPid`），写入 `cgroup.procs`，再发 `exec_continue` 放行 shim；解析失败则发 `exec_err` 给 init 由其清理 shim；超时/取消用该子 cgroup 的 `cgroup.kill`，退出后读子 cgroup `memory.events/cpu.stat` 并 `rmdir`。
6. **可观测性**
   - 指标：`airlock_sandboxes_active`、`sandbox_create_total/seconds{cold|warm}`、`exec_total/duration`、`warm_pool_ready`、`worker_heartbeat_age_seconds` 等；不要加 tenant label。
   - OTel trace：创建、exec、review 主要 span；slog JSON 带 request_id/sandbox_id。

## 验证

```bash
go test -race ./...
# 集成：创建→WS exec→exit 全链路；kill -9 worker 后 6s offline、15s 租约失效、配额释放、重启 GC 生效
# 故障：create/fork 途中 kill -9 CP → 重启后过期 quota_reservations 被回收、pending 幂等键 30s 后转 expired
```

## 验收清单

- [x] 暖池优先放置命中，指标有冷/暖创建延迟。
- [x] 并发配额超限返回 429；租约过期后旧 worker 续约影响 0 行并自毁。
- [x] `kill -9 worker`：租约过期、sandbox 标 `stopped(worker_lost)`、配额释放、重启后无残留。
- [x] `creating` 超过 10s 收敛 failed。
- [x] WS exec 完整跑通，token 过期前可续签，无权限 token 被拒；每 exec 的 `exec_started → exec_continue` 闸门与 `exec-<id>` cgroup 写入生效。
- [x] CP 崩溃自愈：创建/ fork 中途 kill -9 CP 后重启，过期 `quota_reservations` 回收、`idempotency_keys(pending)` 30s 后转 `expired`、配额不泄漏。
- [x] Prometheus 关键面板数据可见；trace 连通。

## 常见坑

- `offline` 阈值（6s）必须小于租约 TTL（15s），否则会向失联 worker 继续调度。
- 租约过期判定必须在同一事务里删除/递增租约，否则旧 worker 恢复后续约成功导致双写/超卖。
- 续约必须一个事务/一条批量 SQL 完成，别在心跳里逐个 sandbox 开事务；用 `RETURNING` 找出未续上的租约，避免漏判。
- worker 本地也记录到期时间，不能只依赖 CP 可达。
- 客户端 WS exit 帧按 DESIGN 5.1 契约（含 `truncated`），与 init `exec_exit` 做好字段映射，不要两边各造一套名字。
