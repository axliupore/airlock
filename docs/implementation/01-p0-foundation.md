# 01 — P0 探索与地基（第 1 周）

对应 DESIGN.md：4.1–4.2、4.4–4.5、4.11、第 11 章。

## 目标

搭出可开发、可验证的仓库与 Linux VM 环境，并用一个一次性原型证明：在 userns + mountns + pidns + netns 内可以用 overlayfs + pivot_root 起 `/bin/sh`，cgroup v2 限额与 seccomp 能生效。

## 范围

- 做：仓库骨架、能力探测脚本、最小 `airlock-sandbox run` 原型、ADR 记录内核发现。
- 不做：控制面、调度、Postgres、护栏、暖池、MCP。

## 前置

- Ubuntu 24.04 x86_64 VM（Lima/colima 或云主机），内核 ≥ 6.8，root 可用。
- Go 1.22+、make、git；Docker 仅用于离线构建 rootfs。

## 产物

```
airlock/
├── go.mod
├── Makefile
├── cmd/airlock-sandbox/      # 先只有 run 子命令
├── internal/native/          # 原型包：ns / rootfs / cgroup / seccomp
├── scripts/setup-vm.sh       # 内核/cgroup/userns/overlay/seccomp 能力探测
├── deploy/                   # 预留（后续放 Dockerfile.worker、docker-compose、systemd unit）
└── docs/adr/0001-*.md
```

## 实施步骤

1. **建仓库骨架**
   - `go mod init github.com/axliupore/airlock`。
   - 建 `Makefile`：`build`、`test`、`test-integration`（后续步骤再填内容）。
   - 建 `scripts/setup-vm.sh`：检查并打印 `cgroup.controllers`、`unshare --user --map-root-user true`、overlayfs userns 挂载、`landlock` ABI、内核版本、`/proc/self/task/*/children` 是否存在（`CONFIG_PROC_CHILDREN`，host pid 映射依赖）与 `/proc/self/status` 是否含 `NSpid` 行、`/proc/sys/kernel/unprivileged_userns_clone` 与 Ubuntu 24.04 的 `/proc/sys/kernel/apparmor_restrict_unprivileged_userns`（AppArmor 限制）等结果。
2. **验证命名空间与 overlay**
   - 写最小原型：`CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWCGROUP` 启动进程；配置 uid/gid 映射（容器 0 → 宿主独享非特权区间）。
   - 在子进程内 `mount(NULL,"/",MS_REC|MS_PRIVATE)` → 挂 overlay（加 `userxattr`）→ 在 pivot 之前把宿主 `/dev/{null,zero,random,urandom,tty}` bind 到 `merged/dev/`（pivot 之后宿主路径不可见）→ `chdir(merged)` → `pivot_root(".", ".")` → `umount2(".", MNT_DETACH)` → `chdir("/")`；挂 `/proc`、`/dev/shm` tmpfs。
   - 在 `/bin/sh` 内验证 `ls /`、`ps`、`mount` 结果；退出后宿主无残留挂载。
3. **验证 cgroup v2 与 seccomp**
   - worker 创建 `airlock.slice/worker-dev/sb-xxx`（父级，不放进程）与 `sb-xxx/init/`，父级写 `memory.max`、`cpu.max`、`pids.max`，把 init 写入 `sb-xxx/init/cgroup.procs`。
   - 写最小 seccomp BPF（例如 `mount` 返回 `EPERM`，`clone3` 返回 `ENOSYS`）并验证 `SIGSYS`/返回值可诊断。
4. **记录 ADR**
   - 写 `docs/adr/0001-userns-overlay-options.md`：记录内核版本、`userxattr` 用法、overlay 失败回退策略、clone3 回退行为。
5. **收尾**
   - 把原型逻辑收进 `internal/native/` 的独立函数，避免后续重写；`airlock-sandbox run` 能一键起最小 shell。

## 验证

```bash
./scripts/setup-vm.sh
go run ./cmd/airlock-sandbox run --rootfs /tmp/test-rootfs -- /bin/sh -c 'id; pwd'
# 预期：uid=0(root) 在 userns 内；pwd=/；宿主看不到沙箱挂载残留
```

## 验收清单

- [x] `scripts/setup-vm.sh` 输出完整能力报告，失败项有明确原因；`CONFIG_PROC_CHILDREN` / `NSpid` 检查有明确结果（缺失时记录回退方案）。
- [x] userns + pidns + mountns + netns 内能启动 `/bin/sh`。
- [x] overlayfs + pivot_root 成功，退出后宿主无挂载/目录残留。
- [x] cgroup v2 的 memory/cpu/pids 限额与计量可用。
- [x] seccomp 能拦截指定 syscall 并区分 EPERM / SIGSYS。
- [x] ADR 记录了本机内核行为与踩坑点。

## 常见坑

- 无 `userxattr` 时 userns 内 overlay 挂载失败；先加 `userxattr`，失败再考虑 worker 在宿主预挂载的回退。
- 先 `MS_PRIVATE` 再挂子挂载，否则挂载会泄漏回宿主。
- 不要在这个阶段写 `Pdeathsig`；Go 中它绑定创建线程，存在误杀风险。
