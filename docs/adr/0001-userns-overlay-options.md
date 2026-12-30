# ADR 0001: user namespace + overlayfs 挂载方式与内核行为记录

- 状态：已接受（覆盖步骤 01–03 的内核发现）
- 日期：2026-12-29
- 相关文档：`DESIGN.md` 4.1–4.6、4.8、附录 A；`docs/implementation/01`–`03`

## 背景

Airlock 的 native 引擎需要在 `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID |
CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP` 内启动 `__init`，
由 `__init` 在 user namespace 里挂载 overlayfs、准备 `/proc` 与设备节点、
再切换到新 root，最终能运行 Python/pytest/numpy 等真实负载。本文记录实现与
实测中确认的内核行为、取舍和回退策略。

## 实测环境

| 项目 | 数值 |
|---|---|
| 开发/验证环境 | OrbStack Docker 容器（`--privileged --cgroupns=host`），Ubuntu 24.04，aarch64 |
| 内核 | `7.3.7-orbstack #1 SMP PREEMPT aarch64`，cgroup v2 unified，无 `/proc/sys/kernel/unprivileged_userns_clone`、无 AppArmor userns 限制 sysctl |
| 能力探测 | `scripts/setup-vm.sh` 全项通过（0 failures / 0 warnings） |
| Landlock | ABI v11（`landlock_create_ruleset(NULL,0,VERSION)` 返回 11）；go-landlock v0.8.1 使用 write-only handled rights |
| seccomp | `actions_avail` 包含 `kill_process kill_thread trap errno user_notif trace log allow`；`clone3` 本身可用（测试返回 `EINVAL`，说明 syscall 存在），profile 显式返回 `ENOSYS` |
| cgroup v2 | controllers：`cpuset cpu io memory pids`；`memory.max/swap.max/peak/events(.local)/oom.group`、`cpu.max`、`pids.max/peak`、`cgroup.kill/freeze` 均存在 |
| 目标架构 | 文档基线 Ubuntu 24.04 x86_64、内核 ≥ 6.8。实现同时编译 `linux/amd64` 与 `linux/arm64`，seccomp 决策表单测覆盖两套 syscall 表；集成测试在 aarch64 环境跑通。 |

## 决定

### 1. user namespace 与身份

- 每个沙箱从位图分配一个独占 slot：容器 `0..65535` → 宿主
  `[base + slot*65536, base + (slot+1)*65536)`（`base=100000`），
  `GidMappingsEnableSetgroups=false`。
- **仅设置 `SysProcAttr.UidMappings/GidMappings` 不够**：子进程仍保持父进程的
  host kuid（在子 userns 内显示为 overflow uid `65534`，没有 capabilities）。
  必须同时设置
  `Credential: &syscall.Credential{Uid: 0, Gid: 0, NoSetGroups: true}`，
  让子进程在写入 uid/gid_map 之后 `setuid(0)` 进入映射后的容器 root。
- `__init` 把控制 socket（fd 3）标为 `FD_CLOEXEC`，避免 forked shim/target 继承
  控制通道；shim 的状态管道（fd 5）也标为 `FD_CLOEXEC`，成功 `execve` 后自动
  关闭，`__init` 在 `wait4` 回收时读状态管道即可区分 `start_error` 与正常的
  退出/信号。
- 不使用 `Pdeathsig`（Go 中它绑定创建线程，会误杀 init）。
- worker 启动时把 `airlock-sandbox` 复制到 `<state_dir>/bin/airlock-sandbox`
  （目录 0755、文件 0755），`__init` 与 shim bind 都使用这份副本。原因：沙箱映射
  后的宿主 uid（如 100000）必须能穿越路径并执行该二进制，而开发时
  `go run` 生成的 `/tmp/go-buildXXXX/b001/exe/...` 位于 0700 临时目录，直接
  执行会 `permission denied`。状态目录及其祖先也必须对映射 uid 可穿越
  （默认 `/run/airlock` 为 0755）。

### 2. overlayfs：userns 内 `userxattr` 为主，worker 预挂载为回退

- 主路径（`OverlayMode=init`，默认）：`__init` 在 userns 内
  `mount -t overlay -o lowerdir=...,upperdir=...,workdir=...,userxattr`。
  内核 ≥ 5.11 支持 userns overlay；`userxattr` 让 overlay 使用
  `user.overlay.*` 而不是需要初始 userns `CAP_SYS_ADMIN` 的 `trusted.overlay.*`。
- **upper/work 所在文件系统限制**：overlayfs 不能把 overlayfs 自己作为
  upperdir。实测在容器 overlay root（`/tmp`）上挂载报
  `overlay: filesystem on .../upper not supported as upperdir`。因此每沙箱磁盘
  由 `diskquota` 提供固定大小 ext4 loop 或 size-limited tmpfs，`upper/` 与
  `work/` 始终位于该挂载内（同时也满足两者同文件系统、以及磁盘硬限）。
  状态目录本身可以位于任意可写文件系统（只存 `disk.img`、`merged/` 空目录）。
- **lower 层文件属主**：lower 模板层由 worker/root 解包，文件属主为宿主 root，
  在映射 0→100000 的 userns 里显示为 `nobody(65534)`，因此写 `/workspace` 等
  会 `EACCES`。`__init` 在挂 overlay 之前直接在 `upper/` 里预建
  `workspace`、`tmp(1777)`、`root(0700)`、`var/tmp(1777)`、`dev`、`proc`、
  `sys`、`.airlock` 等目录并 chown 给映射用户；overlay 合并后这些目录属主为
  容器内 root，可写。lower 其余目录保持不可写（额外防线）。
- **回退路径（`OverlayMode=worker`）**：worker（宿主 root）预挂载 overlay。
  实测发现：宿主 userns 创建的 mount 被新 userns 的 mount namespace 继承后带
  `MNT_LOCKED`，`pivot_root` 到该 mount 返回 `EINVAL`（纯宿主 root 无 userns
  时正常，说明是 locked mount 所致）。因此该模式在 `__init` 里改用
  `chroot(merged) + chdir("/")` 切换 root：overlay mount 已由 init 的私有
  mount namespace 持有并随其退出销毁；`__init` 不保留任何宿主路径 fd；
  exec 目标受 seccomp（禁 `mount/open_tree/move_mount/chroot` 等）、空 bounding
  set 与 Landlock 约束，无法逃回旧 root。此路径仅作旧内核不支持 `userxattr`
  时的兼容回退，默认不启用。
- **挂载点准备顺序**（踩坑点）：在 userns 内先 `MS_REC|MS_PRIVATE`，再挂
  overlay；然后**在 pivot/chroot 之前**完成所有来源于宿主路径的挂载：
  - `/dev/{null,zero,full,random,urandom,tty}` bind（先清理模板层可能带的
    设备节点）；
  - shim 二进制 bind 到 `merged/.airlock/bin/airlock-sandbox`（并尽力 remount
    read-only；Landlock 同时将 `/.airlock` 排除在可写路径外）；
  - `/sys/devices/system/cpu` 只读 bind 子集；
  - **`/proc` 与 `/dev/shm` 必须在 pivot/chroot 之前挂载**：实测在 userns 内
    `pivot_root` 之后再 `mount("proc", "/proc", "proc", ...)` 返回 `EPERM`；
    在 `merged/proc` 上预先挂载后随 root 切换仍在 `/proc` 生效。
- pivot 之后对 `/proc` 敏感项用只读 bind `/dev/null` 遮盖（目录用空目录 bind）：
  `kcore, keys, timer_list, sched_debug, sysrq-trigger, acpi, scsi, kallsyms,
  modules, irq, bus`（不存在的路径跳过，例如本机内核无 `/proc/kcore`）；
  `/proc/sys` 自 bind 后 remount read-only（失败仅记 warning）。

### 3. seccomp 与 clone3 回退

- 纯 Go BPF 构造器（`internal/native/seccomp`）生成 classic BPF：
  `load arch` → `jeq AUDIT_ARCH_X86_64/AARCH64`（否则 `KILL_PROCESS`）→
  `load nr` → x86_64 检查 `__X32_SYSCALL_BIT` → 规则 → 默认动作。
- `clone3` 在 deny profile 中返回 `ENOSYS`（errno 38），glibc/Go 自动回退到
  `clone`，这样可对 `clone` 的 flags 做参数过滤（含 `CLONE_NEW*` 任一 bit →
  `EPERM`）。Go 1.26 运行期与 Python 在该配置下正常工作（pytest/numpy/pip 兼容
  测试通过，无 SIGSYS）。
- 参数过滤：`clone` namespace flags、`ioctl(TIOCSTI)`、`socket` domain 仅
  `AF_UNIX/AF_INET/AF_INET6` 且 `type & 0xf ∈ {SOCK_STREAM,SOCK_DGRAM}`（屏蔽
  `SOCK_NONBLOCK/CLOEXEC` 高位，禁 `SOCK_RAW`）。
- 安装：`no_new_privs=1` 后 `seccomp(SECCOMP_SET_MODE_FILTER, TSYNC, ...)`，
  覆盖 Go shim 的全部线程；设置 `PR_SET_DUMPABLE=0`。
- profile 同时支持 `deny`（默认 allow）与 `allow`（默认 `KILL_PROCESS` 白名单）
  两种模式；默认使用 deny 以避免 `KILL_PROCESS` 诊断性差的问题。`SIGSYS`
  在 `__init` 中映射为 `denied`（集成测试用自定义 profile 把 `uname` 映射为
  `kill_process` 验证）。单位测试用用户态 BPF 解释器验证两套架构的决策表。

### 4. 身份、能力、rlimits 与 shim 顺序

`__exec`（`airlock-sandbox __exec`）实际顺序：

1. 读 fd 3 的 spec；阻塞读 fd 4 闸门，直到 worker 把 host pid 写入
   `exec-<id>/cgroup.procs` 后发 `exec_continue`；
2. `setrlimit(NOFILE=1024, CORE=0)`；
3. **先清空 bounding set**（`PR_CAPBSET_DROP 0..cap_last_cap`，此时仍为
   userns root 持有 `CAP_SETPCAP`），再 `setgroups([])`（`setgroups=deny` 时
   忽略 EPERM）、`setgid`、`setuid`（默认 uid 0 时为空操作）；
4. `capset` 清空 effective/permitted/inheritable（在 setuid 之后，execve 无法
   回填）；
5. `PR_SET_DUMPABLE=0`、`no_new_privs=1`；
6. 解析 argv[0]（按 spec 的 PATH），`chdir(cwd)`；
7. Landlock（write-class handled rights）；
8. seccomp（TSYNC）；
9. `unix.Exec`（不返回）。

注：文档附录 A.3 的抽象顺序是 `setuid → 清 caps`；实现上把 bounding set 清空
放在 setuid 之前、`capset(0)` 放在 setuid 之后，原因是非 root uid 下
`PR_CAPBSET_DROP` 需要 `CAP_SETPCAP`。最终安全属性一致：目标进程
`CapEff=0, CapBnd=0, NoNewPrivs=1`（集成测试断言）。

### 5. Landlock

- 采用 `github.com/landlock-lsm/go-landlock v0.8.1` 的 `NewConfig(AccessFSSet(...))`
  自定义配置，只把写类权限（write/remove/make*/truncate）放入
  `handled_access_fs`；读/执行完全不限制（避免挡住 `/proc/self/*`、
  `/dev/urandom`、`/sys/devices/system/cpu`）。
- 可写路径：`/workspace`、`/tmp`、`/dev/shm` 目录，以及 `/dev/null`、
  `/dev/zero`、`/dev/tty` 文件（`RWFiles`）；其余写默认拒绝。
  集成测试用 `/var/tmp`（1777 但不在白名单）验证 Landlock 返回 `EACCES`，
  并验证 `/workspace,/tmp,/dev/shm,/dev/null` 可写。
- ABI 在 `init_ready.LandlockABI` 上报；不可用时 `__init` 增加 warning
  `airlock_landlock_enabled=0`，worker 记录日志，shim 跳过（降级）。
  本机 ABI v11；go-landlock v0.8.1 最高支持 V8，写类权限用法不受影响
  （BestEffort 按 ABI 降级）。

### 6. cgroup v2 与 OOM / pids 归因（实测要点）

- 层级：`airlock.slice/worker-<id>/sb-<id>/{init,exec-<id>}`；`sb-<id>` 本身不放
  进程，先写 `subtree_control` 再创建 `init/` / `exec-*`。
- `exec-<id>/memory.max` 取 `min(90%, session-16MiB)` 且严格小于会话上限；
  `memory.oom.group=1`。`exec-<id>/pids.max` 取会话上限的留余量值
  （`reserve = min(16, session/2)`，至少 1），把 fork 炸弹挡在 exec 子 cgroup，
  给 `__init` 的 Go 运行期线程和并发 exec 留出 fork 余量。实测 pids.max=24 时
  不留余量会耗尽 Go init 线程导致 init 退出；留余量后 fork 炸弹返回 `EAGAIN`，
  会话保持可控（重复 5 次通过）。
- **`memory.events.local` 语义实测**（与直觉不同，实现以此为准）：
  - 子 cgroup 自己触顶：`exec/local` 的 `max/oom/oom_kill/oom_group_kill`
    均递增；会话父级 `.local` 的 `oom` 不增。
  - 父级会话触顶：`sess/local` 的 `max` 与 `oom` 递增，但 `oom_kill` 仍为 0；
    被选中的 exec 子 cgroup 因 `oom.group=1` 整组被杀，其 `.local` 出现
    `max=0, oom=0, oom_kill>0, oom_group_kill>0`。
  - 因此 worker 归因规则：
    `ownOOM = execEvents.OOM > 0`；
    `victimOfParentOOM = sessionEvents.OOM > base && execEvents.OOM == 0 &&
    execEvents.OOMKill > 0`。两者都报 `ExitReason=oom` 并把 `OOMKilled=true`；
    会话级 OOM 通过 `sessionEvents.OOM` 增量确认。`runtime.Stats.OOMKills`
    仍读 `memory.events`（层级汇总）。
  - 父级 OOM 测试中，两个并发高内存 exec 可能都被父级 OOM 整组击杀；只要
    归因为 `oom`、init 存活、会话仍可执行简单命令即符合设计。
- 取消/超时：向 `exec-<id>/cgroup.kill` 写 1，等待 `cgroup.events populated=0`
  后 `rmdir`，`setsid`/double-fork 后代同样被清除（集成测试验证）。

### 7. 磁盘硬限与 loop 细节

- `diskquota` 支持 `loop`（默认）与 `tmpfs` 两种每沙箱硬限模式，
  经 `Config.DiskMode` 切换；`upper/` 与 `work/` 都位于 `<sb>/disk/` 挂载内。
- loop 实现踩坑：
  - `LOOP_CTL_GET_FREE` 的返回值是 ioctl 的系统调用返回值，参数被忽略；
    用 `unix.IoctlGetInt` 会得到 0，必须直接 `Syscall(SYS_IOCTL, ctl,
    LOOP_CTL_GET_FREE, 0)`。
  - `LOOP_CTL_GET_FREE` + `LOOP_SET_FD` 需进程内互斥锁，否则并发建沙箱会抢到
    同一个空闲 loop 设备（`EBUSY`，集成测试暴露）。
  - 设置 `LO_FLAGS_AUTOCLEAR` 后不能在挂载前关闭 loop fd（最后一个引用关闭
    会立刻 detach）；应保持 loop fd 打开直到 `mount(2)` 成功，再关闭；
    `Close` 优先同步 `umount(2)`，`EBUSY` 时回退 `MNT_DETACH`，随后删除镜像。
  - tmpfs 模式挂载后需把挂载根目录 chown 给沙箱宿主 uid 并保持 0700，
    否则 `__init`（映射到该 uid）无法穿越 `/disk`（loop ext4 默认 0755 无此问题）。
- ext4 镜像固定大小（稀疏 `truncate`），`mkfs.ext4 -F -q -E
  lazy_itable_init=1,lazy_journal_init=1`，写满触发 `ENOSPC`；镜像本身就是宿主
  磁盘上的上限（`stat` 的 apparent size 恒为配置值）。`Create` 要求
  `DiskBytes ≥ 16MiB`。
- 未实现 `project quota` 模式（需 xfs/ext4 project quota 且更依赖宿主文件系统
  配置）；按实现文档“loop 或 project quota（二选一为主）、tmpfs 为备选”，
  当前提供 loop + tmpfs 两种可配置模式，满足硬限验收。

### 8. 协议与进程模型补充

- 帧格式严格 `[4B BE length][1B version=0x01][1B type-code][JSON body]`；
  `length` 包含 version/type/body；收发缓冲上限 32KiB；具 fd 的消息用
  `sendmsg/recvmsg + SCM_RIGHTS`，接收使用 `MSG_CMSG_CLOEXEC`。
- worker 单读者 dispatch goroutine 按 `exec_id` 路由 `exec_started` /
  `exec_exit` / `exec_err`；每个 exec 有 pending→active 状态，`exec_continue`
  前先注册 active，避免极快退出的 exit 帧丢失。
- host pid 映射：优先枚举 `/proc/<init>/task/*/children`（跳过 zombie），为空
  则回退扫描 `/proc/*/status` 的 `PPid`；读取 `NSpid` 取最后一项匹配
  `exec_started.ns_pid`，必须唯一；失败则向 init 发 `exec_err` 并清理 exec
  cgroup。单元/集成测试覆盖 `NSpid` 映射与并发创建。
- 输出：每个 exec 的 stdout/stderr 由独立后台 pump goroutine 从 pipe 读取到
  有界缓冲（默认每流 1MiB，`Config.OutputLimitBytes` 可配），超限丢弃并记录
  `Truncated`；由于 pump 不依赖消费者读取，子进程不会因慢消费者阻塞，且
  `Wait` 在清理 cgroup 后等待 pump EOF，`Exit.Truncated` 结果确定。
- 冷启动实测（OrbStack 容器、模板本地、磁盘镜像预建在容器 overlay 上）：
  `Create` 从 `cmd.Start()` 到收到 `init_ready` 并发出 `go` 为 **2–7 ms**
  （测试日志 `cold_start=2ms..7ms`）。该数字仅作记录，不代表跨主机/冷页缓存/
  真实 VM 的表现，后续按 DESIGN 第 10 章用 benchmark 复测。

## 后果与残余风险

- 无 `userxattr` 的旧内核依赖 `OverlayMode=worker` + chroot 回退；该回退比
  pivot_root 路径少一层“旧 root 已卸载”保证，受私有 mount namespace、无宿主
  路径 fd、seccomp 禁 mount/chroot 与 Landlock 约束，默认不启用。
- lower 模板层文件以宿主 root 属主只读暴露；模板层中的可写目录需由
  `PrepareUpper` 预建到 upper（当前预建 `/workspace,/tmp,/root,/var/tmp` 及
  结构目录）；若某模板需要其他可写路径（如 `/home/user`），应后续在模板
  manifest 中声明 writable_paths 并同步给 PrepareUpper/Landlock。
- 仅支持 x86_64 与 aarch64 syscall 表；其他架构编译/运行会在 seccomp 层被
  `KILL_PROCESS`。
- 文件 API、PTY、暖池、网络 proxy、快照等按路线图留待后续里程碑；当前
  `WriteFile/ReadFile/List/Snapshot/Resize/TTY` 明确返回未实现错误或占位。
- Go 工具链：`go-landlock v0.8.1` 要求 `go >= 1.24`（`go.mod` 设为 `1.24.0`），
  高于文档基线的 Go 1.22；代码本身未使用 1.24 专有语言特性，若需支持 1.22
  可降到支持更老 Go 的 landlock 版本，或改为直接封装 Landlock syscall。
