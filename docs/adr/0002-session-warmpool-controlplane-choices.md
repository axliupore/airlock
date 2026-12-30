# ADR 0002: 会话/暖池、控制面存储与 WS exec 的实现取舍

- 状态：已接受（覆盖步骤 04–06）
- 日期：2026-12-29
- 相关文档：`DESIGN.md` 3.4–3.5、4.7–4.10、5.1–5.6、附录 B/D

## 1. 会话与文件 API（步骤 04）

### 1.1 PTY
- 主机侧（worker）用 `github.com/creack/pty` 分配 master/slave：master 留在
  worker，slave 通过 `exec_req` 的 SCM_RIGHTS 传给 `__init`，由 `__exec` 以
  `Setsid+Setctty+Ctty=0` 作为 stdio；PTY 下 stderr 合并到 stdout，`Stderr()`
  返回空 reader。
- `Resize` 直接在 worker 对 master 调 `pty.Setsize`（TIOCSWINSZ），内核将窗口
  变化通知前台进程组，不需要经 init 转发；初始 rows/cols 缺省 24x80。
- 输出读取与写入共享 master：后台 pump 读 master 到有界缓冲，`Stdin` 用
  no-op-Close 包装写 master，避免关闭 stdin 时把读端一并关闭；Linux PTY 关闭
  slave 后 read 返回 `EIO`，pump 将其视为 EOF。

### 1.2 文件 API（openat2）
- `__init` 在 pivot 之后持有 `rootfd = open("/", O_PATH|O_DIRECTORY|O_CLOEXEC)`；
  所有文件操作由 init 执行 `openat2(rootfd, rel, flags, mode,
  RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS)`，默认不启用 `RESOLVE_NO_SYMLINKS`
  （`Config.FileNoSymlinks` 或模板 `no_symlinks` 可开启）。
- worker 在发请求前规范化路径：去掉全部前导 `/`，拒绝 `..` 段与 NUL；空路径
  映射为 `.`。symlink 在沙箱内解析（例如 `/workspace/etc_link -> /etc` 只会
  命中 rootfs 内的 `/etc`，不会逃到宿主）；`/proc/self/root/...` 魔术链被
  `RESOLVE_NO_MAGICLINKS` 拒绝。
- 协议：`file_open_req` 可附带一个数据 fd（写路径 memfd）；init 打开目标后
  用 `copy_file_range` 尝试整段拷贝，遇 `EXDEV/ENOSYS/EINVAL/EOPNOTSUPP` 回退
  到 read/write 循环（先 seek/truncate 重置）。`file_ok` 始终通过 SCM_RIGHTS
  回传打开后的 fd，worker 读文件/`Readdir` 直接操作该 fd，写路径收到后关闭。
- 限制：默认读写上限 16MiB（`Config.MaxFileBytes`）；写入先 limit+1 探测，
  超过返回 `errFileTooLarge`；读取对 regular 文件先 fstat 检查再 `LimitReader`。

### 1.3 暖池（Warm Pool）
- 预热容器以临时 id `warm-<pid>-<seq>` 创建，cgroup 为 `sb-warm-<...>`，
  使用模板默认 Hostname(`sandbox`)/Workdir/Env；init 完成挂载、进入
  `sb-warm-*/init/` 后停在等待 `go` 的状态；worker 启动 wait goroutine 与
  dispatcher 但不发 `go`。
- **暖容器不使用 `CLONE_NEWCGROUP`**：否则 init 的 cgroup namespace 根会引用
  旧 `sb-warm-*`，迁出后无法立即 `rmdir`（需要 tombstone/GC）。去掉后 claim
  时把 init host pid 写入新 `sb-<id>/init/cgroup.procs`，旧 warm cgroup 的
  `init/` 与父目录都为空，`Session.RemoveEmpty` 立即删除，测试确认无残留。
- 预热容器按模板默认资源建盘（DiskBytes）；claim 若请求的 DiskBytes 大于预热
  容器磁盘则跳过暖池走冷创建（计入 miss）。claim 创建新 session 写入目标
  memory/cpu/pids 限额，迁移 init pid，删除旧 cgroup，再发带 per-sandbox
  hostname/env/workdir 覆盖的 `go`。
- 预热容器状态目录在 `sandboxes/warm-*`，claim 后不改名（避免移动挂载点）；
  Manager 活动映射以新 sandbox id 登记，GC 保护集合同时记录活动沙箱的目录
  basename 与暖池 ready 容器 id/basename，因此 GC 不会误删已 claim 沙箱或
  ready 暖容器。
- 每模板一个后台 pool goroutine，串行预热到 target；claim 取走（LIFO）后
  signal 补齐；预热失败指数退避（50ms→1s）；`Manager.Close(ctx)` 停止并销毁
  未领取暖容器。`WarmStats` 暴露 target/ready/hits/misses。
- 实测 claim 延迟见 `benchmarks/README.md`（P50 ≈ 0.4ms，目标 ≤20ms）。

### 1.4 清理 / GC
- 销毁顺序：发 `shutdown` → 等 init 退出（2s）→ `sb-<id>` cgroup.kill/等待空
  （最长 5s）→ 关闭控制连接并 failAll →（worker 预挂载模式）卸载 merged →
  卸载/删除每沙箱磁盘与镜像 → 删除 sandbox 目录 → 释放 uid slot。
- `Manager.GC(ctx, alive)` 扫描 `sandboxes/*` 与 worker 下 `sb-*` cgroup，
  跳过活动沙箱、已 claim 暖容器目录、暖池 ready 容器；其余先尝试卸载
  merged/disk 再 `RemoveAll`，cgroup 走 `Session.Destroy`（kill→等空→rmdir）。
  init 被杀后由新 Manager GC 清理的集成测试通过。

## 2. 控制面（步骤 05–06）

### 2.1 数据库与迁移
- 使用 `pgx/v5`（pgxpool）+ `goose/v3` 嵌入式迁移（`internal/store/migrations`），
  迁移文件含 Up/Down；`MigrateUp/MigrateDown` 用于启动与测试往返。
- `audit_events` 增加 BEFORE UPDATE/DELETE 触发器强制 append-only（应用层
  仍只调用 INSERT helper）。
- `idempotency_keys` 在 DESIGN 列基础上增加 `status_code`、`created_at`、
  `updated_at` 以支持 pending 30s 判定与重放原始状态码；`workers` 增加
  `usage`、`updated_at`。

### 2.2 鉴权与令牌
- API Key 形如 `ak_<32hex>`，仅存 SHA-256 十六进制；scope 支持
  `sandbox:rw`、`approval:write`、`audit:read`、`admin`（admin 隐含全部）。
- 自实现 Ed25519 JWT（header `EdDSA`，payload `Claims`，签名
  `base64url(header).base64url(payload)`）：
  - sandbox token：`typ=sandbox, tenant, sandbox_id, scopes=[exec], exp`
    （默认 10 分钟，可配 5–15 分钟）；
  - internal token：`typ=internal, worker_id, scopes=[internal]`（CP→worker 调用）；
  - worker agent token：`typ=worker, worker_id, scopes=[worker]`（worker→CP 调用）。
- worker 启动用共享 `worker_token`（`Authorization: Bearer`）调
  `/internal/workers/register`，响应下发 worker agent token 与 CP Ed25519
  公钥；worker 用公钥验 internal token，CP 验 worker token。worker agent 请求
  遇 401 会用 bootstrap 重新注册刷新 token（轮换接口）。
- 私钥持久化为 PKCS#8 PEM（0600，`--jwt-key` 或 state dir 自动生成）。
- `POST /v1/sandboxes/{id}/token` 为 ready/running 沙箱续签；已建立的 WS 不因
  token 过期断开。CP 返回的 `exec_url` 直接指向 worker `/v1/sandboxes/{id}/exec`。

### 2.3 创建 / 配额 / 幂等
- 事务顺序：per-tenant `pg_advisory_xact_lock` 串行化 → 计算活跃 sandbox
  states(`creating/ready/running/stopping`) 的 spec 资源求和 + 未过期
  `quota_reservations` → 超限返回 429 `quota_exceeded`（`details.dimension`、
  `Retry-After`）→ 插 reservation(30s) → 调度选 worker（FOR UPDATE 锁候选
  worker）→ 插 sandbox(`creating`) + lease(epoch=1, 15s) → 提交 → 事务外调
  worker `/internal/sandboxes`（10s 超时）→ 成功条件更新 `creating→ready` 并
  删 reservation；失败标 `failed`、删 lease/reservation 并释放配额。
- 幂等：先 `INSERT ... ON CONFLICT DO NOTHING` 抢 `pending`；冲突时 `FOR
  UPDATE` 读行：`done` 且未过期返回存下的 raw JSON/状态码；`pending` 且
  created_at 未超 30s 返回 409 `idempotency_in_progress` + `Retry-After`；
  超 30s 或 `expired` 原子重置为 pending 重试。业务失败将 key 标 `expired`
  允许重试；`Reap` 定期把 >30s pending 转 expired。
- 调度：过滤 online 且心跳 ≤6s、容量满足 cpu/mem/max_sandboxes、模板在
  capacity.templates（空视为可拉取）；打分
  `1000*has_warm + 100*normalized_free - running*5`，tie 按 worker id；无候选
  返回 503 `no_capacity` + `Retry-After`。
- DELETE：锁 sandbox 行 → `stopping` → 事务外带 epoch 调 worker DELETE（404
  视为成功；`force=true` 忽略失败）→ 条件更新 `stopped`、删 lease、审计；
  已 stopped 幂等返回且不再调 worker；failed 返回 409。worker 侧 DELETE 校验
  epoch，不匹配返回 409 且不销毁（fencing）。

### 2.4 租约 / 续约 / Reconcile
- 心跳在单事务内更新 worker `last_heartbeat/state=online/warm/usage`，并用
  `internal/control/lease.Renew` 一条批量 SQL
  `UPDATE ... FROM unnest($1::text[], $2::bigint[]) ... RETURNING sandbox_id`
  续约；返回集合外的本地沙箱由 worker agent 立即销毁。worker agent 本地也
  记录每条租约的 lastRenewed，超过 LeaseTTL（15s，默认）未续上则自毁，不依赖
  CP 可达。
- CP `Reap`（`internal/control/reconcile.Loop` 默认 5s 调用，也可单测/手动调）：
  1) >6s 无心跳 worker 标 offline；2) `creating` >10s → failed(create_timeout)
  并删 lease/审计；3) `lease.Expire` 删过期租约 → 同事务
  `stopped(worker_lost)` + 审计 + 释放配额；4) TTL 到期沙箱调 worker 销毁
  （force 兜底，reason=ttl）；5) 删过期 reservation；6) pending>30s 幂等键转
  expired。
- Worker reconcile（agent 每 2s 上报实际沙箱 epoch/state，接收
  `{desired,delete,create}`）：
  - CP 侧对 `creating` 且实际 running/ready 的同 epoch 沙箱自动提升为 `ready`
    （覆盖 CP 在 worker 创建成功后、提交 ready 前崩溃的自愈）；对实际 failed
    或 worker 上报 Failed 的 creating 沙箱标 failed/删 lease/审计。
  - worker 对 delete 列表（本地多余或 epoch 过期）调用 DestroyLocal；对
    create 列表（缺失的 creating）调用 Manager.Create 并记录 epoch，失败则
    下次上报 `failed`；每轮跑一次 `Manager.GC` 清扫残留目录/cgroup。
- 已实现 CP loop 包 `internal/control/reconcile`，worker 循环在
  `internal/worker.Agent.Run`。

### 2.5 WS exec 与记录
- Worker `WS /v1/sandboxes/{id}/exec`：token 从 `Authorization: Bearer` 或
  query `token` 读取；校验签名/过期/type=sandbox/scope=exec/沙箱 id 与租户
  匹配；不合法在升级前返回 401/403/404。首帧 JSON
  `{cmd,cwd,env,tty,rows,cols,timeout_ms}`；后续客户端帧
  `{type:stdin,data}`、`{type:resize,rows,cols}`、`{type:signal,signal}`。
- 首帧后先调 CP `/internal/review`（占位始终 allow，写 decisions 行并返回
  decision_id）；非 allow 发 `exit{reason:"denied"}`。随后 `sb.execWithID`
  使用预生成 exec_id 走同一闸门/`exec-<id>` cgroup 路径。
- 服务端帧：`{type:"stdout"|"stderr",data}`、`{type:"error",code,message}`、
  最终 `{type:"exit",reason,exit_code,signal,usage:{cpu_usec,maxrss_bytes,
  oom_killed,truncated}}`（`WSExitFrame` 字段无 omitempty，保证零值也出现）。
  `maxrss_bytes` 映射 worker 的 `Exit.PeakMemoryBytes`（init rusage 与 cgroup
  memory.peak 的较大者）。
- 退出后先调 CP `/internal/execs` 写 `execs`（cmd_preview 256 截断 + sha256、
  tty、decision_id、started/ended、exit_reason/exit_code、usage）、
  `usage_daily.exec_count+1`、`audit_events(exec_completed)`，再发 WS exit。
- WS 客户端断开时 cancel exec context，映射为 `killed` 并 cgroup.kill。

### 2.6 可观测性
- `internal/obs`：自实现轻量 Prometheus 文本 registry（counter/gauge/
  histogram，低基数 labels），`/metrics`：
  CP 暴露 `airlock_sandbox_create_total/seconds`（`mode=cold|warm`）、
  `airlock_sandboxes_active{template,tier}`、`airlock_warm_pool_ready`、
  `airlock_worker_heartbeat_age_seconds{worker}`、`airlock_exec_total` 等，
  实时 gauge 由 DB 聚合填充；worker 暴露 `warm_pool_ready`、`exec_total`、
  `exec_duration_seconds`、`exec_first_byte_seconds`、`exec_cpu_usec_total`、
  `sandbox_memory_peak_bytes`、`sandboxes_active`。不含 tenant label。
- Trace：实现 W3C `traceparent` 解析/生成与 span 记录（`obs.StartSpan/
  WithTraceparent/InjectTraceparent`），CP/worker HTTP 中间件与 CP↔worker
  客户端均传播 `traceparent`，默认导出为 slog JSON span；测试用 exporter
  验证 CP→worker create 与 worker→CP review 共享 trace id。未引入完整
  OpenTelemetry SDK/exporter（保持依赖轻量，后续可换真实 OTLP exporter）。

## 3. 已知边界

- 暖池 claim 后状态目录仍为 `sandboxes/warm-*`（不移动挂载中的磁盘/overlay
  路径）；对外可见的 id/cgroup/租约均为新 sandbox id，GC 通过保护集合兼容。
- worker reconcile 对“CP 期望 ready/running 但本地缺失”的非 creating 沙箱不
  自动重建（无可恢复的内存/进程状态），依赖租约过期/worker_lost 收敛；对
  creating 缺失可重建。
- CP 的 `exec:wait` 端点未实现（DESIGN 5.1 允许由 MCP/客户端封装 WS）。
- 轻量 trace 非完整 OTel SDK；指标 registry 非 client_golang，但输出兼容
  Prometheus 文本格式。
