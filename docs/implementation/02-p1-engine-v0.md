# 02 — P1 引擎 v0（第 2 周）

对应 DESIGN.md：4.2–4.3、4.6、4.8、8.2、附录 A.1–A.2。

## 目标

定义 `pkg/runtime` 稳定接口，实现能用 Worker 侧 `createCold` 创建沙箱、通过 `__init`/`__exec` 执行单次命令并返回退出码的最小 native 引擎。

## 范围

- 做：`Runtime/Sandbox/Exec` 接口、`__init` 协议骨架、流式 stdio、python 模板 rootfs、`goFrame` 与 `init_ready` 握手。
- 不做：资源过滤（下一步）、PTY、文件 API、暖池、控制面。

## 前置

- 完成 01，具备可用的 overlay/pivot_root 原型。
- Ubuntu 上 Docker 可用于离线构建模板（运行期不用 Docker）。

## 产物

```
pkg/runtime/                 # 接口与类型（按 DESIGN 8.2 定义）
cmd/airlock-sandbox/         # __init / __exec / run
internal/native/
├── rootfs/                  # overlay、pivot_root、挂载准备
├── process/                 # init 监督循环、shim
└── initproto/               # 帧编解码 + SCM_RIGHTS
internal/worker/             # 先放冷创建 Manager 与 UID 区间分配
templates/python/
├── build.sh                 # docker export → layer
├── manifest.json
└── seccomp/profile.yaml     # 占位，下一步完善
```

## 实施步骤

1. **先定接口**
   - 按 DESIGN 8.2 落 `pkg/runtime/runtime.go`：`Spec`、`Resources`、`NetworkSpec`、`ExecSpec`、`Exit`、`Stats`、`Exec`/`Sandbox`/`Runtime` 接口。
   - 注意 `internal/native` 不可被外部模块导入；若要作为库发布，后续把实现迁到 `pkg/native`。
2. **模板 rootfs**
   - `templates/python/build.sh`：用 Dockerfile 基于 `ubuntu:24.04` 安装 python3/pip/常用库 → `docker create` + `docker export` → 解压为只读 layer，生成 `manifest.json`（`workdir:/workspace`、`env`、默认资源）。
3. **`__init` 启动与握手**
   - Worker `createCold`：建 upper/work/merged → 分配宿主 uid/gid 区间 → 建 cgroup（先只建目录）→ chown upper/work → 写 initConfig 到 memfd/临时文件 → `exec.Command(self, "__init")`，`ExtraFiles` 传控制 socketpair 与 spec fd。
   - `SysProcAttr`：`CLONE_NEWUSER|NEWPID|NEWNS|NEWNET|NEWUTS|NEWIPC|NEWCGROUP` + uid/gid 映射 + `GidMappingsEnableSetgroups:false`；不设 `Pdeathsig`。
   - init 挂载后发 `init_ready{pid, mount_ok, warnings, protocol_version, capabilities}`；worker 校验主版本兼容后等 `go{sandbox_id, hostname, env?, workdir?}`，init 应用覆盖后进入监督循环。
4. **`__exec` 与 exec 流**
   - 协议帧严格按 `[4B big-endian length][1B version=0x01][1B type-code][JSON body]`，`length` 含 version+type-code+body；type-code 查 4.8 数值表（如 `exec_req=0x03`、`exec_exit=0x06`）；fd 用 `SCM_RIGHTS`。错误载荷统一 `{code, errno, message}`，超 32KB 的请求返回 `exec_err{code:"E2BIG"}`。
   - `exec_req` 携带 `argv/cwd/env/tty/rows/cols/timeout_ms/rlimits` 与 stdio fd；init fork `__exec` shim（阻塞在闸门 pipe）→ 暂时只做 `chdir + execve`，seccomp/Landlock 下一步加；per-exec cgroup 同步在步骤 04 接入。
   - 输出经 pipe/pty fd 流式回 worker；init 用 `wait4` 收退出状态，上报 `exec_exit`（`exit_code + usage`）。
5. **退出原因与用量**
   - 先实现 `exited/signaled/start_error/timeout/killed/denied` 的判定骨架；`oom` 下一步接 cgroup。
6. **清理**
   - 销毁：发 `shutdown` → 等待 init 退出（超时或进程未清则 `cgroup.kill` 兜底并等待 `cgroup.procs` 消失）→ 删目录/cgroup；启动时清理残留目录与挂载。

## 验证

```bash
go test -race ./...
make test-integration
# 集成测试：创建沙箱 → exec `python3 -c 'print(1)'` → 断言 stdout=1、exit_code=0 → destroy
```

## 验收清单

- [x] `pkg/runtime` 接口与 DESIGN 8.2 一致，类型可序列化。
- [x] 能从模板冷创建沙箱并在 500ms 量级内 ready（先记录实测，不设死目标）。
- [x] init 握手 `init_ready → go` 无竞态。
- [x] 流式捕获 stdout/stderr 与退出码正确。
- [x] `go test -race ./...` 通过；集成测试通过。
- [x] 沙箱销毁后无残留目录/cgroup/挂载。

## 常见坑

- 绝不在多线程 Go 进程里裸 fork 后跑 Go 代码；只用 `exec.Command`。
- `ExtraFiles` 对应 fd 3/4，注意 socket fd 不要带 CLOEXEC 被提前关掉。
- 帧头是 `[length][version][type-code]`：`length` 包含 version+type-code+body，`body` 内不要重复 type；`version` 不兼容时必须报错断开并记录 `protocol_mismatch`。
- `__exec` 二进制路径与 cwd 都是 pivot 后的沙箱内路径：shim 必须在 pivot 前 bind/预置到 rootfs（如 `/.airlock/bin/airlock-sandbox`），cwd 用沙箱内绝对路径（如 `/workspace`）。
