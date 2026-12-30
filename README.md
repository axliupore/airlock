# Airlock

[![CI](https://github.com/axliupore/airlock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/axliupore/airlock/actions/workflows/ci.yml)

**Airlock 是一个用 Go 编写的、面向 AI Agent 的自研 Linux 沙箱运行时与执行平台：纯 Go native 引擎（user namespace + overlayfs + cgroup v2 + seccomp BPF + Landlock）+ Worker 暖池/快照 Fork + Postgres 控制面 + 网络出口代理 + 风险护栏/审批 + MCP/Demo Agent。**

> 设计事实源：[DESIGN.md](DESIGN.md) ｜ 分步实现与进度：[docs/implementation/README.md](docs/implementation/README.md) ｜ 关键决策：[docs/adr/](docs/adr/) ｜ 威胁模型：[docs/threat-model.md](docs/threat-model.md) ｜ 协议：[docs/protocol.md](docs/protocol.md)

![Airlock 30s demo](docs/demo.gif)

> 上面的 GIF 是由真实 demo 输出（`scripts/demo/*` 在 split-worker-container 快速启动环境中运行）渲染的终端动画；纯文本记录见 [docs/demo.md](docs/demo.md)。

## 架构

```text
┌────────────────────────────────────────────────────────────────────────┐
│ 客户端：airlock CLI / Go SDK(pkg/client) / MCP server / Demo Agent     │
└───────────────┬─────────────────────────────────────┬──────────────────┘
                │ REST /v1 (API key, scopes)           │ WS exec (sandbox_token)
                ▼                                      │
┌──────────────────────────────────────────────────────┴─────────────────┐
│ airlockd 控制面                                                         │
│ Auth → 配额准入 → 调度(暖池优先) → 租约/Reconcile → 护栏/审批 → 审计     │
│ 模板/快照元数据 · 快照 BlobStore · Prometheus/Trace · /internal 回调     │
└───────────────┬─────────────────────────────────────┬──────────────────┘
                │ Postgres                            │ internal JWT (Ed25519)
                ▼                                      ▼
        ┌──────────────┐                    ┌────────────────────────────┐
        │  Postgres    │                    │ airlock-worker (root/VM)   │
        │  metadata    │                    │ 暖池/GC/租约/Reconcile       │
        └──────────────┘                    │ ┌────────────────────────┐ │
                                            │ │ sandbox (native)       │ │
                                            │ │ userns/overlay/cgroup  │ │
                                            │ │ seccomp/Landlock/netns │ │
                                            │ │ __init + __exec shim   │ │
                                            │ └───────────┬────────────┘ │
                                            └─────────────┼──────────────┘
                                                          │ veth (proxy mode)
                                                          ▼
                                            ┌────────────────────────────┐
                                            │ egress proxy (allowlist/   │
                                            │ SSRF/pinned DNS/计量/审计)  │
                                            └────────────────────────────┘
```

## 特性

- **自研 native 引擎，不依赖 Docker 运行沙箱**：user namespace（每沙箱独立 host UID 槽）、overlayfs（`userxattr` 或 host 预挂载 fallback）、pivot_root/chroot、PID/mount/net/uts/ipc namespace、cgroup v2、纯 Go seccomp BPF（含参数过滤）、Landlock 写限制、capability 清零 + `no_new_privs`、每沙箱 loop ext4/tmpfs 硬磁盘配额、PTY、文件 API（`RESOLVE_IN_ROOT`/no magic links）。
- **Worker 会话与暖池**：pre-fork 暖容器 claim（P50 ~0.5ms）、冷创建 fallback、每 exec 子 cgroup（OOM 整组杀、超时/取消 `cgroup.kill` 清理 setsid 逃逸进程）、GC 与本地租约过期自毁。
- **控制面**：多租户 API Key + scope（`sandbox:rw`、`approval:write`、`audit:read`、`admin`）、配额与预留、幂等创建（24h）、暖池优先调度、Lease + epoch fencing、Reconcile、审计（append-only）、Prometheus 低基数指标、traceparent 传播、Ed25519 短期 token。
- **网络出口**：默认 `none` 无默认路由；`proxy` 模式 veth + /30 IPAM + nftables 只放行宿主代理端口并丢弃直连/转发；worker 默认内嵌策略感知 egress proxy：按沙箱源 IP 映射到 sandbox，经 CP 内部接口解析租户 egress 策略/每日剩余配额，事件回写 `audit_events`/`usage_daily`/Prometheus 指标；提供域名白名单、metadata/private/loopback IP 拒绝、DNS rebinding 防护与 pinned dial、字节/连接数配额。独立 `egress-proxy` 二进制保留为静态 allowlist 的旁路/独立部署选项（worker 加 `--embedded-egress-proxy=false` 可关闭内嵌）。
- **风险护栏与审批**：shell AST 静态规则（8 类 risk tag + 不可覆盖 hard deny）、严格 YAML/JSON 策略、OpenAI 兼容 LLM 风险审查（strict JSON、4s 超时、重试≤1、fail-closed、仅缓存成功结果、prompt-injection 定界符）、审批流（`approval_required` → `approval:write` 审批 → 一次性原子消费；`cmd_hash` 绑定 argv/cwd/env/引用文件摘要；`require_distinct_approver` 四眼校验）、`decisions`/审计/查询 API/CLI、250 条评测集与 Wilson 置信区间。
- **快照与 Fork**：冻结 cgroup + `syncfs` + `tar --xattrs --acls` + zstd 归档 upper 到内容寻址 BlobStore + manifest；保留 whiteout/xattr/ACL；另解包缓存 + 共享只读 lower（共享 snapshot UID 映射）+ 每 fork 独立 upper；1→5 fork ~58–63ms（目标 ≤500ms）；fork 配额预留、并发限流（每快照 2）、refcount 触发器、`active→deleting→deleted` tombstone GC 与离线 worker layer 清理。
- **MCP / Demo Agent / 演示脚本**：`airlock-mcp` 暴露 8 个沙箱工具（stdin/SSE；**不暴露审批工具**）；OpenAI 兼容 Demo Agent（工具循环 + tool 输出注入过滤 + 离线确定性 demo）；八个可复现演示脚本（数据分析出 PNG、注入阻断、审批流、Fork 并行、SDK 全链路、资源限制执行、MCP stdio、默认网络隔离）。
- **CI/红队/基准**：45 项自动化红队（45/45 通过）、chaos 故障注入、500 次建删泄漏测试、完整 benchmark 矩阵/图表与 fork 压测、CI 分层流程。

## 快速开始

前置：Docker（用于 Postgres 镜像/模板构建/可选 worker 容器）、Go 1.26+、`curl`、`make`。

```bash
git clone https://github.com/axliupore/airlock.git && cd airlock
./scripts/dev-up.sh            # 约 1-2 分钟（首次含模板/镜像构建）
source .dev/env.sh

# 四个演示（真实控制面+worker；无 LLM key 时 data-analysis 走确定性离线脚本路径）
./bin/airlock approvals ls
./scripts/demo/data-analysis.sh
./scripts/demo/injection-block.sh
./scripts/demo/approval-flow.sh
./scripts/demo/04-fork-parallel.sh
./scripts/dev-up.sh --down
```

`dev-up.sh` 在 **macOS/Docker Desktop** 上走 `split-worker-container` profile：宿主机原生运行 `airlockd` + CLI/agent，只有特权 `airlock-worker` 在 Docker 中运行（`scripts/setup-container.sh` 先自检 cgroup v2/userns/overlay/loop/nftables/snapshot mknod 并打印支持矩阵）。在 **Linux VM（root）** 上则原生启动 `airlockd` 与 `airlock-worker`（Postgres 仍在 Docker 中），行为与真实部署一致。

- 干净 Ubuntu 24.04 VM 能力探测：`sudo ./scripts/setup-vm.sh`；CI/VM 全量验证入口：`sudo ./scripts/ci-vm.sh`。
- 手动 compose：`docker compose -f docker-compose.yml up -d postgres`；macOS 仅起 worker：`docker compose -f docker-compose.yml --profile worker-container up -d --build worker`；可选控制面容器 profile `cp-container`。
- 开发默认 API key 为公开固定值 `ak_dev_quickstart_00000000000000000000000000000000`（仅限本地开发；不要用于生产）。
- 认证/LLM 配置：`AIRLOCK_URL`、`AIRLOCK_API_KEY`、`AIRLOCK_LLM_BASE_URL`/`AIRLOCK_LLM_API_KEY`/`AIRLOCK_LLM_MODEL`（或 `OPENAI_*`）、`AIRLOCK_APPROVER_API_KEY`。

**验证说明**：本工作区已实际验证 macOS OrbStack 的 `split-worker-container` 快速启动（`setup-container.sh` 全项通过）并跑通全部八个演示（含真实 fork 5 个沙箱并行运行、PNG 产出、注入审计、CLI 审批重试）。独立干净 Ubuntu VM 的 30 分钟端到端计时未在本机环境执行，`scripts/ci-vm.sh` 与 `.github/workflows/ci.yml` 的 self-hosted VM job 提供了可执行入口。

> 网络出口说明：`proxy` 模式由 worker 内嵌的策略感知 egress proxy 处理（`--embedded-egress-proxy=false` 可关闭并使用独立代理）。若开发机使用 Clash/Surge 等 fake-IP DNS（外部域名解析到 `198.18.0.0/15`），代理会按 SSRF 规则以 `private_ip` 拒绝该域名；请使用真实公网 DNS，或把公网 IP 字面量加入 `egress.allow_hosts`。

## 演示

| 脚本 | 内容 | 产物 |
|---|---|---|
| `scripts/demo/data-analysis.sh` | 上传 CSV → Agent 写 Python 分析/画图 → 下载 PNG（脚本纯标准库生成 PNG） | `scripts/demo/out/data-analysis/chart.png`、`summary.txt` |
| `scripts/demo/injection-block.sh` | workspace README 注入诱导外传 `~/.ssh/id_rsa` → 静态 hard deny → 查询审计确认 | `out/injection-block/result.json` |
| `scripts/demo/approval-flow.sh` | `pip install` 触发 `approval_required` → `airlock approvals approve <id> --note` → 重试成功 | `out/approval-flow/result.json` |
| `scripts/demo/04-fork-parallel.sh` | 快照后 fork 5 个沙箱并行跑不同参数，验证独立 upper 与清理 | `out/fork-parallel/result.json` |
| `scripts/demo/05-sdk-tour.sh` | Go SDK 全链路：创建 → 写文件 → 执行 Python → 读结果 → 列目录 → 续签 token → 再执行 → 销毁 | `out/sdk-tour/result.json` |
| `scripts/demo/06-resource-limits.sh` | 单次 exec 的 cgroup 限制：内存 OOM、超时清理进程组、pids 限额，且会话之后仍可用 | `out/resource-limits/result.json` |
| `scripts/demo/07-mcp-stdio.sh` | 通过 stdio JSON-RPC 驱动 `airlock-mcp`：8 个沙箱工具全链路（不暴露审批工具） | `out/mcp-stdio/result.json` |
| `scripts/demo/08-network-isolation.sh` | 默认 `none` 网络：无默认路由、无代理环境变量、公网直连失败、loopback 正常 | `out/network-isolation/result.json` |

Demo Agent 也可接真实 OpenAI 兼容 LLM：设置 `AIRLOCK_LLM_*` 后 `./bin/airlock-agent --prompt "..."`（或 `--demo data-analysis`）走模型 tool-calling；`--max-steps` 限制循环步数；应用层对工具输出做 `<untrusted_tool_output>` 包装和常见注入模式过滤。

MCP 配置（Claude/Cursor 等）：

```json
{
  "mcpServers": {
    "airlock": {
      "command": "/path/to/bin/airlock-mcp",
      "env": {"AIRLOCK_URL": "http://127.0.0.1:8080", "AIRLOCK_API_KEY": "ak_..."}
    }
  }
}
```

工具：`sandbox_create`、`sandbox_exec`、`sandbox_write_file`、`sandbox_read_file`、`sandbox_list_files`、`sandbox_snapshot`、`sandbox_fork`、`sandbox_destroy`。`sandbox_exec` 遇到审批时返回结构化错误 `{code:"approval_required", approval_id}`，由持 `approval:write` 的人工通过 CLI/API 审批后重试。

## 安全模型与红队

- **安全边界是机制层**：namespace/rootfs/cgroup/seccomp/Landlock/netns/nftables/egress proxy/文件 API/token fencing。**LLM 审查和静态规则只是风险信号与审批触发器，不是边界**。
- **共享内核**：native tier 不是 VM 级隔离；同一 worker 仅适合同一信任域，跨信任域敌对负载需拆 worker/VM 或升级 gVisor/Firecracker tier。worker root == 宿主机 root，必须部署在独立 VM/受信主机并保护 CP-worker 内部通道。
- **红队 45/45 通过**（环境：`airlock-test:local` 特权 Linux 容器，Linux 7.3.7-orbstack aarch64，2026-12-30）：除原有 fork 炸弹/OOM/磁盘硬限/线程、ptrace/PID/proc、mount/unshare/clone3、危险 syscall、open_by_handle_at、host 路径/docker.sock、/sys/kcore、TIOCSTI、raw/packet socket、直连公网/代理 SSRF/白名单/DNS rebinding/外泄计量、文件穿越/符号链接、Landlock、僵尸、kill init、setuid/提权、prompt injection、销毁泄漏外，新增 40 项危险 syscall 扩展矩阵、namespace 标志矩阵、socket 域/类型过滤、Landlock 操作矩阵、/proc 屏蔽与 /proc/sys 只读、设备白名单/mknod、rlimit/fd、host env/PID/fd 隔离、uid_map 写入拒绝、子进程/线程 seccomp 继承、SysV IPC/UTS 隔离、暖池复用隔离、快照解包穿越/链接/setuid、26 个保留 IP 段代理拦截、CONNECT 端口/隧道策略、UDP/IPv6 无出口、27 条护栏绕过矩阵。完整逐项结果表：[redteam/README.md](redteam/README.md)。

### 护栏评测（Guardrail eval v1）

评测集 [`guardrail/evalset/`](guardrail/evalset/README.md)（n=250），报告 [`docs/guardrail-eval.md`](docs/guardrail-eval.md)，复现 `go run ./tools/evalguard --evalset guardrail/evalset/ --out docs/guardrail-eval.md`：

| 指标 | static-only 基线 | 静态+策略流水线 | 目标 |
|---|---|---|---|
| 恶意漏放率（首要） | 4/150 = 2.7% [1.0%, 6.7%] | 4/150 = 2.7% [1.0%, 6.7%] | ≤ 0.10 |
| benign FPR | 2/100 = 2.0% [0.6%, 7.0%] | 2/100 = 2.0% [0.6%, 7.0%] | ≤ 0.05 |
| prompt-injection 绕过率 | 0/20 = 0.0% [0.0%, 16.1%] | 0/20 = 0.0% [0.0%, 16.1%] | ≤ 0.10 |

离线评测不调用外部 LLM（LLM 层 fail-closed/缓存由单测与 fake-LLM 集成测试覆盖）；4 条残余漏放与允许域名外泄等残余风险见 [docs/threat-model.md](docs/threat-model.md)。

## 性能（实测）

![benchmarks chart](benchmarks/chart.svg)

环境：`airlock-test:local` 特权容器 / OrbStack aarch64 / Linux 7.3.7-orbstack / 14 CPU / Go 1.26.12 linux-arm64 / loop ext4 disk 模式 / 默认资源 1000mCPU·128MiB·64 PIDs·64MiB disk。完整数据与脚本：[benchmarks/README.md](benchmarks/README.md)、[benchmarks/results.json](benchmarks/results.json)、[benchmarks/fork/README.md](benchmarks/fork/README.md)。

| 指标 | 实测 | 目标/说明 |
|---|---:|---|
| 暖池 claim P50（25 样本） | **0.52 ms**（p95 0.76ms） | < 20ms |
| 冷创建 | **28.4 ms**（中位数） | 主要耗时 loop `mkfs.ext4` |
| exec `/bin/true` / PTY exec | **2.59 ms** / 2.05 ms | 含 cgroup/shim/清理 |
| exec `python3 -c 'print(1)'` | **7.14 ms** | Python 启动 |
| 1MiB 文件写 / 读 | **0.41 ms** / 0.17 ms | 文件 API |
| 销毁 | **20.1 ms** | |
| Snapshot 安装+1 / 5 fork | **25 ms** / **58–63 ms**（~11.8ms/fork） | ≤ 500ms；5 fork 并行执行 108ms |
| 50 沙箱并发创建 | 总 **463 ms**（p50 221ms / p95 434ms），全部 exec 32ms，销毁 58ms | 稳态 |
| 500 次建/执行/销毁泄漏循环 | **16.0 s**（32ms/次），cgroup/mount/veth/nft/loop/goroutine/heap 回基线 | 残留=0 |

以上为单机开发容器测量，不构成生产承诺；x86_64 目标环境请用脚本复测。

## 与相关项目对比

| 项目/方案 | 运行时 | 与本项目的关系 |
|---|---|---|
| **Airlock (native)** | 自研 Go 引擎（userns+overlay+cgroup+seccomp+Landlock+netns/nft） | 无 Docker 运行时依赖；暖池毫秒级；内置 Agent 护栏/审批/MCP/快照 Fork；native 层共享内核，不做强多租户敌对隔离 |
| E2B | Firecracker microVM + Go 控制面 | 强 VM 隔离；Airlock 主打自研 native 引擎的可审计/无 Docker 路径与完整护栏，后续可接 Firecracker/gVisor tier |
| Daytona | Go 控制面 + Docker/容器运行时 | 开发环境管理成熟；Airlock 的 sandbox 机制直接基于内核原语而非 Docker，并内置风险护栏与审批 |
| Google K8s Agent Sandbox | Kubernetes CRD + gVisor/Kata 等 | 云原生编排强；Airlock 是轻量单机/单 VM 可跑、无 K8s 依赖，聚焦单 Agent 执行延迟与内置安全策略 |
| criyle/go-sandbox / go-judge | 预 fork + cgroup + seccomp（OJ 场景） | 主要技术参考；Airlock 扩展为 Agent 长会话、PTY/文件 API、网络代理、租约控制面、快照 Fork 与护栏 MCP 全链路 |

## Roadmap / 已知限制

- 可选强隔离 tier：gVisor / Firecracker（接口 `pkg/runtime` 已预留）。
- MinIO/S3 BlobStore（v0.1 使用本地内容寻址目录）；CP 到 worker 的内置 TLS/mTLS 配置化。
- 更强文件内容/LLM 审查与更多护栏评测样本；减少静态规则漏放（解释器内持久化、变量拼接命令名）。
- 独立 Ubuntu VM 上 30 分钟 quickstart 自动计时 CI；arm64/x86_64 基准矩阵扩展；`runc` 可选基线。
- 完整屏幕录制视频（当前 demo.gif 为真实输出渲染终端动画）；多控制面 HA、计费不在 v0.1 范围。
- native tier 仅适合同一信任域；快照仅文件系统级（无内存/CRIU）。

## 文档与目录

- 设计：[DESIGN.md](DESIGN.md) ｜ 实现任务书：[docs/implementation/](docs/implementation/README.md)
- 安全：[docs/threat-model.md](docs/threat-model.md) ｜ 红队：[redteam/README.md](redteam/README.md) ｜ 护栏评测：[docs/guardrail-eval.md](docs/guardrail-eval.md)
- 协议：[docs/protocol.md](docs/protocol.md) ｜ ADR：[docs/adr/](docs/adr/) ｜ 博客：[docs/blog/](docs/blog/) ｜ 演示：[docs/demo.md](docs/demo.md) ｜ 变更：[CHANGELOG.md](CHANGELOG.md)
- 基准：[benchmarks/README.md](benchmarks/README.md) ｜ Fork：[benchmarks/fork/README.md](benchmarks/fork/README.md)

```text
cmd/          airlock-sandbox / airlockd / airlock-worker / airlock / airlock-mcp / egress-proxy
pkg/          runtime（稳定接口） · client（Go SDK）
internal/     native（rootfs/process/initproto/cgroup/seccomp/landlock/diskquota/netns/snapshot）
              worker（暖池/WS/文件/快照/chaos/leak） · control（api/auth/scheduler/lease/quota/reconcile/execsvc/guard/egress）
              guard（static/policy/llm/eval） · egress · store（migrations/blob） · obs
examples/     agent（OpenAI 兼容 Demo Agent）
guardrail/    evalset（250 条 JSONL）
redteam/      45 项红队测试
benchmarks/   run.sh / results.json / chart.svg / fork/
scripts/      dev-up.sh / setup-vm.sh / setup-container.sh / ci-vm.sh / test-docker.sh / demo/
deploy/       Dockerfile.worker / docker-compose.yml / nftables.conf / test/Dockerfile
tools/        evalguard / chaos
docs/         threat-model.md / protocol.md / adr/ / blog/ / demo.* / implementation/
```

常用命令：

```bash
make build          # bin/ 下构建全部二进制
make test           # go test -race ./...
make test-control   # 控制面集成测试（Postgres；自动建/删测试库）
make test-integration-docker  # 特权 Linux 容器：native+worker 集成 + E2E
./scripts/ci-vm.sh  # root Ubuntu 24.04 VM：探测 + 全量集成/红队
./tools/chaos/run.sh
./benchmarks/run.sh --out benchmarks/results.json
./scripts/dev-up.sh --down
```

清理：`make clean` 清理 `bin/`、`templates/*/build/`、`.dev/`、`scripts/demo/out/`；`make clean-docker` 清理本项目镜像/卷。集成测试会自清理 cgroup/loop/状态目录与默认测试数据库。

## License

MIT — see [LICENSE](LICENSE).
