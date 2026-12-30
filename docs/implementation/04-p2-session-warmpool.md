# 04 — P2 会话协议与暖池（第 4 周）

对应 DESIGN.md：4.7–4.10、4.13、4.8 协议表、附录 B。

## 目标

把一次性沙箱升级为可长期复用、支持并发 exec 的会话沙箱：PID 1 reaper、信号/超时、PTY 与 resize、文件 API、pre-fork 暖池，并实现完整的崩溃清理。

## 范围

- 做：`__init` 监督循环、多 exec 并发、PTY、文件 API（openat2）、暖池预热/claim、GC/清理、输出限制与背压。
- 不做：控制面与调度、网络代理、护栏。

## 前置

- 完成 03，cgroup/seccomp/Landlock 可稳定工作。

## 产物

```
internal/native/process/      # reaper、信号、per-exec cgroup kill、PTY 分配
internal/native/initproto/    # 完整消息：init_ready/go/exec_req/exec_started/exec_continue/exec_signal/exec_exit/file_*/exec_err/error/reset/ping/pong/shutdown
internal/native/rootfs/       # 文件 API openat2 路径规范化
internal/worker/              # WarmPool、claim、Manager GC、per-exec cgroup 写入
cmd/airlock-sandbox/          # __init / __exec / run
benchmarks/                   # v0 基线脚本与结果（benchmarks/README.md）
```

## 实施步骤

1. **PID 1 监督循环**
   - `signal.Notify(SIGCHLD)` + 统一 `wait4(-1, WNOHANG)` reaper，按 pid 映射回 `exec_id` 上报退出与 rusage；不要与 `os/exec` 的 `Wait` 混用。
   - PID 1 显式处理 `SIGTERM/SIGINT/SIGCHLD`（未注册信号会被内核免疫）；退出前 kill 全部子进程。
2. **每个 exec 的完整生命周期**
   - init 收到 `exec_req` → 创建闸门 pipe，`exec.Command(self, "__exec", specfd)`（shim 启动后先阻塞读闸门），`Setpgid:true`，记录 `pgid=child pid`，上报 `exec_started{exec_id,ns_pid,pgid}`（`ns_pid` 为沙箱 PID ns 内 pid）。
   - **host pid 映射**：worker 不能用 `ns_pid` 直接写宿主机 cgroup；枚举 `/proc/<init_host_pid>/task/*/children` 得到 init 子进程的 host pid（依赖 `CONFIG_PROC_CHILDREN`；缺失时回退扫描 `/proc/*/status` 中 `PPid` 等于 init host pid 的进程），再用 `/proc/<host_pid>/status` 的 `NSpid` 行**最后一项**等于 `ns_pid` 匹配出该 exec 的 host pid 与 pgid；`exec_id` 由 worker 生成并校验 `^[a-zA-Z0-9_-]{1,32}$`。
   - **映射失败处理**：唯一匹配失败时 worker 向 init 发 `exec_err{exec_id, code:"EIO"}`，由 init 按 `exec_id` 关闭闸门 pipe 并 kill 对应子进程（worker 此时不知道 shim 的 host pid，不能直接 kill），worker 清理该 `exec-<id>` 空 cgroup 并记告警。
   - worker 创建/定位 `sb-<id>/exec-<exec_id>/` 并把解析出的 host pid 写入其 `cgroup.procs`，确认成功后发 `exec_continue{exec_id}`；init 收到后向闸门 pipe 写 1 字节放行，shim 才开始 `rlimit/…/seccomp/execve`。
   - 超时/取消 → 对 `exec-<exec_id>` 执行 `cgroup.kill`（`setsid`/double-fork 逃不出）；worker 侧保留兜底定时器；退出后确认子 cgroup 为空并 `rmdir`。
   - 输出上限（默认 1MB/exec，可配）：超限停止转发并截断，`truncated=true`；WS/审计侧同样截断。
   - 退出原因：`exited/signaled/timeout/oom/killed/start_error/denied`；`SIGSYS → denied`，`SIGXCPU → timeout`；`oom` 由 `exec-<id>/memory.events`（父级 events 辅助）判定。
3. **PTY**
   - Worker 用 `creack/pty` 分配 master/slave；slave 经 `exec_req` 传给 init，由 `__exec` 作为 stdio 并 `Setsid+Setctty` 或 `TIOCSCTTY`；PTY 合并 stderr 到 stdout。
   - resize：客户端 -> worker 对 master `Setsize`，无需转发到 init。
   - 沙箱内不挂 devpts；`/dev/pts` 无需存在。
4. **文件 API（openat2）**
   - 新增 `file_open_req/file_ok/file_err`；init 统一 `openat2(rootfd, rel, flags, RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS)`；`RESOLVE_NO_SYMLINKS` 默认关闭、可配置。
   - worker 规范化路径：去前导 `/`，拒绝 `..` 段与 NUL；读 fd 经 `SCM_RIGHTS` 回传；写将内容落到 memfd/临时文件后传 fd，init `copy_file_range` 失败回退 `read/write`。
   - 大小限制：读默认 16MB，写 16MB；`stat/list` 用 `openat2` + `statx(AT_EMPTY_PATH)` / `getdents`。
5. **暖池**
   - 每模板 `warm_pool[template]`（默认 2）；容器状态 `warming→ready→claimed→running→dead`，一次性不复用。
   - 预热容器创建时只带模板默认 `Env/Workdir/Hostname`；使用临时 cgroup 名 `sb-warm-<pool_id>/init/`（init 已在 `init/` 内）与已分配的宿主 uid 区间；claim 时新建 `sb-<sandbox_id>` 与 `init/`（`exec-<exec_id>/` 等每次 exec 时再建），把 init 的 host pid 迁入新 `init/cgroup.procs`，再自底向上删除旧 `sb-warm-*`，随后写配额。
   - `claim(template)`：原子取 ready 容器 → 绑定 sandbox id/tenant/policy → 写 `memory.max/cpu.max/pids.max` → veth 移入 netns（proxy 模式在步骤 07 接入）→ 发 `go{sandbox_id, hostname, env?, workdir?}` → 返回 ready；队列空则冷创建。
   - 指标：`warm_pool_ready`、命中率、冷启动耗时。
6. **清理与 GC**
   - 销毁顺序：`shutdown` → 对 `sb-<id>` 执行 `cgroup.kill` → 轮询 `cgroup.procs`/`cgroup.events populated` 确认子树为空 → 删网络（步骤 07 接入后）→ 卸载（仅宿主预挂载回退模式）→ 删 upper/work/merged → 自底向上 `rmdir` `exec-*`/`init`/`sb-<id>` cgroup。
   - worker 启动时扫描 `/sys/fs/cgroup/airlock.slice/*`（含残留 `sb-warm-*` 暖池临时 cgroup）、`/run/airlock/sandboxes/*`、`/proc/self/mountinfo`、`airlock-*` veth，清理不属于活跃租约的残留。
   - `reset` 消息保留但 MVP 不复用容器。
7. **benchmark v0 基线**
   - 测 warm claim、冷创建、exec `/bin/true`、`python -c 'print(1)'`、idle 内存占用；`benchmarks/run.sh` 约定 `--baseline`（只跑 v0 子集）与 `--out <file>` 参数；原始 JSON 与结论写入 `benchmarks/README.md`，作为后续性能回归基线（不等第 11 周才第一次测）。

## 验证

```bash
go test -race ./...
make test-integration
# 场景：同一沙箱连续 exec（文件/长驻进程保留）；PTY spawn /bin/sh 并 resize；
# 文件 API 穿越/符号链接；setsid 子进程被 exec cgroup.kill 清除；kill -9 init/worker 后重启 GC 无残留
./benchmarks/run.sh --baseline --out benchmarks/results-v0.json
```

## 验收清单

- [x] 同一沙箱多次 exec 文件系统状态与长期运行进程（PTY/REPL/后台进程）保留；每次 exec 是独立进程，shell 环境变量不跨 exec 自动保留（需显式传 env 或在交互会话中维护）。
- [x] 并发 exec 输出不串流，退出码与 rusage 正确；每个 exec 的 pid 在 `exec_continue` 前已写入 `exec-<id>/cgroup.procs`。
- [x] `setsid`/double-fork 逃逸的子进程随 `exec-<id>` 的 `cgroup.kill` 被清除，子 cgroup 正确回收。
- [x] PTY 交互与 resize 生效（`stty size` 与预期一致）。
- [x] 文件 API 拒绝 `..`/NUL，符号链接不越出 rootfs；大文件限制生效。
- [x] 暖池 claim 路径工作，P50 延迟实测并记录（目标 ≤20ms）；claim 后 init 已迁入 `sb-<id>/init/`、旧 `sb-warm-*` 已删除无残留。
- [x] kill -9 init/worker 后重启 GC 无 cgroup/挂载/目录/veth 残留。
- [x] 所有协议消息 code/version 与 DESIGN 4.8 表一致，有编解码单测。
- [x] benchmark v0 基线跑完，`benchmarks/README.md` 有原始数据与环境说明。

## 常见坑

- reaper 专用 `wait4`，不要在 init 内混用 `os/exec.Cmd.Wait`。
- `__exec` 必须等 worker 把它写进 `exec-<id>/cgroup.procs` 并发 `exec_continue` 后才能继续 setup/execve，避免出现“已 exec 但不在 cgroup 内”的窗口。
- `TIOCSTI` 已被 seccomp 禁用；PTY 控制终端设置要在 shim 内完成。
- 输出背压：慢 WS 消费者不得让 worker 内存无界增长。
- 暖池 `go` 帧必须带 per-sandbox 覆盖值，否则不同租户会共享模板环境。
- claim 迁移 init 到新 `sb-<id>` 后，若旧 `sb-warm-*` 因 cgroup namespace 根引用无法立即 `rmdir`，标记 tombstone 待 init 退出后 GC（或暖容器不启用 `CLONE_NEWCGROUP`，实现时验证）。
