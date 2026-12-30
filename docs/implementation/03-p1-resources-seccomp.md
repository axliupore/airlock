# 03 — P1 资源限制与系统调用过滤（第 3 周）

对应 DESIGN.md：4.4–4.6、4.9、6.8（部分红队）、附录 A.3。

## 目标

让沙箱具备真正的资源上限与系统调用/文件系统防线：cgroup v2 限额与 OOM 判定、纯 Go seccomp BPF（deny 模式 + 参数过滤）、Landlock、能力清空与 rlimits；并跑通 Python/pytest/numpy 兼容性。

## 范围

- 做：cgroup v2 层级（`sb-<id>` 会话父 cgroup + `init/` + per-exec `exec-<id>/`）、限额/计量、OOM 归因、seccomp BPF 构造器与 profile 编译、`clone3→ENOSYS`、`clone` flags 过滤、socket/ioctl 过滤、Landlock 规则、caps/rlimit/no_new_privs、身份顺序、shim 自锁测试、磁盘硬限。
- 不做：PTY、文件 API、暖池、网络代理（下一步/后续）。

## 前置

- 完成 02，能冷创建并 exec 命令。

## 产物

```
internal/native/cgroup/      # CreateSession(sb-<id> + init/)、CreateExec/AddProc/SetLimits/Stats/Kill/Freeze
internal/native/seccomp/     # BPF builder + profile 编译 + 单测
internal/native/landlock/    # 规则封装
internal/native/diskquota/   # 每沙箱 upper 硬限（loop ext4 / project quota）
internal/native/process/     # shim 顺序：rlimit→身份→caps→nnp→chdir→Landlock→seccomp→execve
templates/python/seccomp/    # deny profile + 兼容性测试
```

## 实施步骤

1. **cgroup v2**
   - 层级：`/sys/fs/cgroup/airlock.slice/worker-dev/sb-<id>/` 是**会话父 cgroup**（不放任何进程）；父 cgroup 写 `cgroup.subtree_control` 开 `+memory +cpu +pids +io`，`sb-<id>` 再向自身 `subtree_control` 开 `+memory +cpu +pids`。子级：`sb-<id>/init/` 只放 `__init`，每个 exec 建 `sb-<id>/exec-<exec_id>/`。
   - 父级 `sb-<id>` 写会话总量：`memory.max`、`memory.swap.max=0`、`cpu.max`、`pids.max`；`exec-<id>/` 写入**低于会话上限**的单 exec `memory.max`（预留 init 与并发 exec 余量，如 90% 或减 16MB，可按模板/单次 exec 调更小）并设 `memory.oom.group=1`，保证单 exec 超限先在子 cgroup 触发整组 OOM（子级上限不能等于会话上限，否则父级会因 init 占用先触限）。
   - 计量读：父级 `cpu.stat(usage_usec)`、`memory.current`、`memory.peak`（5.19+ 缺失则降级）、`memory.events(oom_kill)`、`pids.current`；每个 `exec-<id>/` 同样读一份用于单 exec 用量与 OOM 归因。
   - OOM 判定：单 exec 被整组 SIGKILL 且 `exec-<id>/memory.events.oom_kill` 增量 > 0 → 该 exec `ExitReason=oom`，会话仍可用；父级 `sb-<id>/memory.events.oom_kill` 增量 > 0（多 exec 合计触顶，父级 `memory.max` 兜底）时结合 init 是否存活判定会话级 OOM。
   - 取消/超时：对 `exec-<id>` 执行 `cgroup.kill`（`setsid`/double-fork 逃不出）；退出并确认子 cgroup 为空后 `rmdir`。
   - **磁盘硬限（本步必做，不能只靠后台扫描）**：每沙箱 `upper` 必须有硬上限——固定大小 ext4 loop 镜像（写满即 `ENOSPC`）或 xfs/ext4 project quota（root worker 可行）；备选 `upper` 落 `tmpfs`（页面计入 `memory.max`，等于折进内存配额）。提供配置切换；沙箱销毁/快照回收时释放镜像或配额；任何模式下都不能只靠后台扫描（`dd` 几秒就能写满宿主盘）。
   - **loop 模式路径**：loop ext4 镜像挂在 `/run/airlock/sandboxes/<id>/disk/`，其内建 `disk/upper/` 与 `disk/work/`（overlayfs 要求 upperdir 与 workdir 在同一文件系统，不能只把 `upper` 挂成 loop 而让 `work` 留在宿主 fs）；overlay 使用这两个实际路径。project quota 模式同样应作用于包含 `upper/` 与 `work/` 的同一目录树。
2. **seccomp BPF 构造器**
   - 实现约 300 行的 Go 构造器：`load arch` → `jeq AUDIT_ARCH_X86_64/AARCH64` → `load nr` → x86_64 检查 `__X32_SYSCALL_BIT` → deny 列表 → 参数规则 → 默认动作。
   - 参数规则：`clone` 检查 namespace flags 返回 `EPERM`；`clone3` 返回 `ENOSYS`；`ioctl` 检查 `TIOCSTI`；`socket` 限制 `AF_UNIX/AF_INET/AF_INET6`、`type&0xf ∈ {STREAM,DGRAM}`，禁 `SOCK_RAW`。
   - deny 列表按 DESIGN 4.5 落地：mount/umount2/pivot_root/chroot/setns/unshare/mount_setattr/open_tree/move_mount/fsopen/fsmount/fspick、kexec、init_module、bpf、perf_event_open、userfaultfd、io_uring_*、keyctl、ptrace、open_by_handle_at、name_to_handle_at、setuid 系列（shim 完成后）等。
   - profile 支持 `deny`（默认 allow）与 `allow`（严格白名单）两种模式，先只启用 deny；`ERRNO(EPERM)` 优先于 `KILL_PROCESS`。
   - 目标架构支持 x86_64；AARCH64 需按架构维护 syscall 名称→编号映射（可放 `internal/native/seccomp/arch_*.go`）。
3. **shim 安装顺序（附录 A.3）**
   - `rlimits → 可选 setuid/setgid → capset(0) + PR_CAPBSET_DROP → no_new_privs=1 → chdir → Landlock → seccomp(TSYNC) → unix.Exec`。
   - 确认 shim 自己的 Go 运行时 syscall 不触发自锁（futex/epoll/rt_sig* 等必须可用）；先用手工最小 profile 跑 `echo`。
4. **Landlock**
   - 采用 `landlock-lsm/go-landlock`；按 DESIGN 4.5：默认只限制写类权限（写文件、truncate（ABI 3+）、创建/删除/重命名目录项），读保持放开；`/usr,/lib,/lib64,/bin,/sbin,/etc,/proc,/sys,/dev`（`/dev/shm` 除外）只读，`/workspace,/tmp,/dev/shm` 读写；**`/dev/null,/dev/zero,/dev/tty` 必须额外允许写**（否则 `echo x >/dev/null`、`subprocess.DEVNULL` 等会 EACCES）。
   - 记录 ABI 版本；不支持时降级并打点 `airlock_landlock_enabled=0`。
5. **身份与加固**
   - 每沙箱独享宿主 uid/gid 区间（base + slot*65536），userns 内默认 uid 0，模板可指定非 root。
   - `setuid` 在清 caps 之前；bounding set 清空后 `execve` 不会回填 capability。
   - `rlimits`：`NOFILE=1024`、`CORE=0`；不用 `NPROC`（用 `pids.max`）。
   - 屏蔽 `/proc` 敏感文件（只读 bind `/dev/null`）：`kcore/keys/timer_list/sched_debug/sysrq-trigger/acpi/scsi` 等。
6. **兼容性测试**
   - 模板 CI 跑：`python3 -c 'print(1)'`、`pip install`（离线 wheel）、`pytest`、`numpy/pandas import`、`bash -c`、`sh -c 'echo x >/dev/null'`（Landlock 可写 `/dev/null`）、`node -v`（可选）。
   - 任何 `SIGSYS` 必须排查 profile 或 shim syscall。

## 验证

```bash
go test ./internal/native/seccomp/...   # 断言 BPF 决策表
make test-integration                   # OOM（exec 子 cgroup）、pids.max、cgroup.kill 逃逸进程、seccomp 拦截、Landlock 写拒绝、磁盘硬限
```

## 验收清单

- [x] 内存炸弹触发 exec 子 cgroup 整组 OOM，exit reason = `oom`，会话仍可控（可继续执行简单命令）；父级 OOM 正确归因；宿主内存稳定。
- [x] fork 炸弹被 `pids.max` 拦住，沙箱仍可控。
- [x] `setsid`/double-fork 逃出进程组的子进程能被 `exec-<id>` 的 `cgroup.kill` 清除，退出后该子 cgroup 被 `rmdir`。
- [x] 磁盘硬限生效：沙箱内持续写大文件触发 `ENOSPC`/配额上限，宿主磁盘不增长；loop 模式下 `disk/upper` 与 `disk/work` 同文件系统、overlay 可正常挂载。
- [x] `mount`/`unshare`/`ptrace`/`io_uring_setup`/`open_by_handle_at` 均返回 EPERM 或被 KILL（可诊断）。
- [x] `clone3` 返回 ENOSYS 且 `clone` 带 namespace flags 被拦。
- [x] `AF_PACKET`/`AF_NETLINK` socket 与 `AF_INET + SOCK_RAW` 均被拒。
- [x] Python/pip/pytest/numpy 兼容性测试通过（含 `echo x >/dev/null`）。
- [x] Landlock 生效：向只读路径写失败，`/workspace`、`/tmp`、`/dev/shm`、`/dev/null` 可写；不支持时有降级指标。
- [x] 宿主看不到沙箱 `/proc` 敏感文件，越界写路径失败。

## 常见坑

- cgroup v2 的 no-internal-process 约束：`sb-<id>` 父 cgroup 不能放进程（`__init` 放 `init/`、exec 放 `exec-<id>/`），否则子 cgroup 开不了控制器。
- BPF 必须检查 `arch`，否则 x86_64 之外的 ABI 可绕过；x32 也要处理。
- TSYNC 用于多线程 Go shim，不能只用 `prctl(PR_SET_SECCOMP)`。
- `SECCOMP_RET_KILL_PROCESS` 对诊断不友好，非高危 syscall 用 `ERRNO`。
- Landlock 规则太严会挡住 `/proc`、`/dev/urandom`、`/sys/devices/system/cpu`，按上面的只读路径保留；同时别忘了把 `/dev/null`、`/dev/zero`、`/dev/tty` 加入可写例外。
