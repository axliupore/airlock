# Airlock

[![CI](https://github.com/axliupore/airlock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/axliupore/airlock/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)

> **给 AI Agent 一个隔离、可复制、可审计的 Linux 工作区。**
>
> 几毫秒拿到沙箱，执行命令、读写文件、快照 Fork；默认断网，联网只走白名单代理；危险操作有护栏和人工审批。

![Airlock 30s demo](docs/demo.gif)

Airlock 用 Go 从零实现了一个 Linux 沙箱运行时，并把 Agent 需要的控制面、网络出口、护栏审批和 MCP 接入串成完整链路。**沙箱运行时不需要 Docker daemon**——namespace、cgroup、seccomp、Landlock、nftables 直接落在内核原语上（Docker 仅用于 Postgres、模板构建和 macOS 下的特权 worker 容器）。

**你可以用它做什么？**

- 给 Coding Agent 一个不会污染宿主机的执行环境
- 快照后 Fork 出多个沙箱，并行尝试不同参数或分支
- 默认禁止外网，只允许白名单域名并做计量与审计
- 在 Claude、Cursor 等 MCP 客户端里调用 8 个沙箱工具
- 高风险命令要求人工审批，支持四眼校验
- 用 Go SDK、REST 或 CLI 把沙箱嵌进自己的 Agent 平台

## 为什么是 Airlock

| | |
|---|---|
| **快** | 暖池 claim P50 **0.52 ms**；快照后 1→5 Fork **58–63 ms** |
| **轻** | 一套 Go 服务 + Postgres；运行沙箱不依赖 Docker daemon |
| **深** | userns + overlayfs + cgroup v2 + seccomp BPF + Landlock + netns/nftables |
| **可控** | 默认 `none` 网络；`proxy` 模式域名白名单、SSRF 防护、pinned DNS、字节配额 |
| **可审计** | append-only 审计、Prometheus 指标、traceparent、exec 用量记录 |
| **Agent 友好** | REST/WS、Go SDK、CLI、MCP server、OpenAI 兼容 Demo Agent |
| **经过攻击测试** | 45/45 红队用例、250 条护栏评测、500 次建删泄漏测试 |

> **安全边界先说清楚**：native tier 共享宿主机内核，适合同一信任域；跨租户敌对负载请拆 worker/VM，或等待未来的 gVisor/Firecracker tier。LLM 审查和静态规则是风险信号与审批触发器，不是安全边界。详见 [威胁模型](docs/threat-model.md)。

## 30 秒快速开始

前置：Go 1.26+、Docker、`curl`、`make`。

```bash
git clone https://github.com/axliupore/airlock.git && cd airlock
./scripts/dev-up.sh              # 首次约 1–2 分钟
source .dev/env.sh

./scripts/demo/data-analysis.sh    # CSV → Agent 写 Python 分析/画图 → 下载 chart.png
./scripts/demo/injection-block.sh  # 提示注入诱导外传 SSH key → hard deny → 审计确认

./scripts/dev-up.sh --down
```

`dev-up.sh` 会按平台自动选择模式：

- **macOS / Windows**：`airlockd`、CLI 跑在宿主机，只有特权 `airlock-worker` 跑在 Docker 里（`split-worker-container`）
- **Linux（root）**：`airlockd` 与 `airlock-worker` 原生运行，Postgres 在 Docker 里

开发默认 API key 是固定值 `ak_dev_quickstart_00000000000000000000000000000000`，**仅限本地开发**。认证与 LLM 配置使用 `AIRLOCK_URL`、`AIRLOCK_API_KEY`、`AIRLOCK_LLM_BASE_URL` / `AIRLOCK_LLM_API_KEY` / `AIRLOCK_LLM_MODEL`（或 `OPENAI_*`）、`AIRLOCK_APPROVER_API_KEY`。

### 其他启动方式与清理

- 只起 Postgres：`docker compose -f docker-compose.yml up -d postgres`
- macOS 只起 worker：`docker compose -f docker-compose.yml --profile worker-container up -d --build worker`
- 可选控制面容器：`--profile cp-container`
- 能力探测：`./scripts/setup-container.sh`（特权容器）或 `sudo ./scripts/setup-vm.sh`（Ubuntu VM）
- Linux VM 全量验证：`sudo ./scripts/ci-vm.sh`
- 清理构建产物：`make clean`；清理项目镜像/卷：`make clean-docker`

> **网络小提示**：若本机使用 Clash/Surge 等 fake-IP DNS（外部域名解析到 `198.18.0.0/15`），`proxy` 模式会按 SSRF 规则以 `private_ip` 拒绝该域名；请使用真实公网 DNS，或把公网 IP 字面量加入 `egress.allow_hosts`。

## 演示

没有 LLM key 也能跑：`data-analysis` 会走确定性离线脚本路径，所有 demo 的结果都可复现。

| 脚本 | 演示内容 |
|---|---|
| `scripts/demo/data-analysis.sh` | 上传 CSV → Agent 写 Python 分析与画图 → 下载 `chart.png` / `summary.txt` |
| `scripts/demo/injection-block.sh` | workspace README 提示注入诱导外传 `~/.ssh/id_rsa` → 静态 hard deny → 查询审计 |
| `scripts/demo/approval-flow.sh` | `pip install` 触发 `approval_required` → CLI 批准后重试成功 |
| `scripts/demo/04-fork-parallel.sh` | 快照后 Fork 5 个沙箱并行跑不同参数，验证独立 upper 与清理 |
| `scripts/demo/05-sdk-tour.sh` | Go SDK 全链路：创建 → 写文件 → 执行 → 读结果 → 续签 token → 销毁 |
| `scripts/demo/06-resource-limits.sh` | 内存 OOM、超时清理、pids 限额，且沙箱会话之后仍可用 |
| `scripts/demo/07-mcp-stdio.sh` | 用 stdio JSON-RPC 驱动 `airlock-mcp` 的 8 个沙箱工具 |
| `scripts/demo/08-network-isolation.sh` | 默认 `none` 网络：无默认路由、公网直连失败、loopback 正常 |

产物在 `scripts/demo/out/` 下的各个 demo 子目录里。Demo Agent 也可以接真实 OpenAI 兼容 LLM：

```bash
./bin/airlock-agent --prompt "分析 /workspace 里的销售数据并画图"
```

MCP 配置（Claude / Cursor 等）：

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

MCP 工具：`sandbox_create`、`sandbox_exec`、`sandbox_write_file`、`sandbox_read_file`、`sandbox_list_files`、`sandbox_snapshot`、`sandbox_fork`、`sandbox_destroy`。它**刻意不暴露审批工具**：`sandbox_exec` 遇到审批时返回 `{code:"approval_required", approval_id}`，由持 `approval:write` 的人通过 CLI/API 批准后重试。

## 架构

```text
CLI / Go SDK / MCP / Demo Agent
        │ REST /v1 (API key)  +  WS exec (sandbox token)
        ▼
   airlockd ────── Postgres（元数据 / 配额 / 租约 / 审计）
        │ internal JWT (Ed25519)
        ▼
   airlock-worker（root / VM）
        │
        ├─ sandbox：userns / overlayfs / cgroup / seccomp / Landlock / netns
        └─ egress proxy：allowlist / SSRF / pinned DNS / 配额 / 审计
```

核心模块：

- `internal/native` — 内核原语、`__init`/`__exec` shim、rootfs、cgroup、seccomp、Landlock、netns、快照
- `internal/worker` — 暖池、WS exec、文件 API、快照/Fork、GC
- `internal/control` — API、鉴权、调度、租约、配额、护栏与审批桥接、审计
- `internal/guard` — shell AST 静态规则、策略引擎、LLM 风险审查、评测
- `internal/egress` — 代理、IP 校验、pinned dial、计量
- `pkg/client` — Go SDK；`cmd/` — 6 个服务/工具入口（另有 `examples/agent`）

## 能做什么

### 沙箱与执行

- 每个沙箱独立 user namespace（独立 host UID 槽）、overlayfs、PID/mount/net/uts/ipc namespace、cgroup v2
- 纯 Go seccomp BPF（含参数过滤）、Landlock 写限制、capability 清零 + `no_new_privs`、`RESOLVE_IN_ROOT` 文件 API
- CPU / 内存 / PIDs / 磁盘配额可调；每个 exec 独立子 cgroup：OOM 整组杀、超时/取消清理 setsid 逃逸进程
- PTY、长会话、多 exec 并发；loop ext4 或 tmpfs 硬磁盘配额

### 暖池与快照 Fork

- 预 warm 容器 claim，冷创建 fallback；暖池 claim P50 约 0.5 ms
- 快照：冻结 cgroup + `syncfs` + `tar --xattrs --acls` + zstd 写入内容寻址 BlobStore 与 manifest
- 保留 whiteout / xattr / ACL；Fork 共享只读 lower + 每 fork 独立 upper
- refcount 触发器、并发限流、tombstone GC 与离线 worker layer 清理

### 网络出口

- 默认 `none`：无默认路由，直连公网 IP 被 nftables 丢弃
- `proxy`：veth + /30 IPAM + nftables 只放行代理端口；worker 默认内嵌策略感知 egress proxy
- 域名白名单、metadata/private/loopback IP 拒绝、DNS rebinding 防护、pinned dial
- 每租户每日字节配额、连接数限制；事件写入 `audit_events` / `usage_daily` / Prometheus
- 独立 `egress-proxy` 二进制保留为静态 allowlist 旁路；worker 加 `--embedded-egress-proxy=false` 可关闭内嵌

### 护栏与审批

- shell AST 静态规则：8 类 risk tag + 不可覆盖 hard deny
- 严格 YAML/JSON 策略；OpenAI 兼容 LLM 风险审查（strict JSON、4s 超时、重试 ≤1、fail-closed、prompt-injection 定界、只缓存成功结果）
- 审批流：一次性原子消费；`cmd_hash` 绑定 argv / cwd / env / 引用文件摘要；`require_distinct_approver` 四眼校验
- 250 条评测集；决策与审计可查询，CLI/API 可审批

### 控制面与多租户

- API Key + scope（`sandbox:rw`、`approval:write`、`audit:read`、`admin`）
- 配额与预留、24h 幂等创建、暖池优先调度、Lease + epoch fencing、Reconcile
- append-only 审计、Prometheus 低基数指标、traceparent 传播、Ed25519 短期 token

## 安全与验证

机制层是安全边界：namespace / rootfs / cgroup / seccomp / Landlock / netns / nftables / egress proxy / 文件 API / token fencing。**LLM 审查和静态规则只是风险信号与审批触发器，不是边界。**

- **红队：45/45 通过**（特权 Linux 容器，Linux 7.3.7-orbstack aarch64，2026-12-30）。覆盖 fork/OOM/磁盘/线程炸弹、ptrace/PID/proc、mount/unshare/clone3、40 项危险 syscall 扩展矩阵、namespace/socket 参数矩阵、Landlock 操作矩阵、`/proc` 与设备策略、rlimit/fd、uid_map 写入拒绝、host env/PID/fd 隔离、seccomp 继承、SysV IPC/UTS 隔离、暖池复用、快照解包穿越/链接/权限、保留 IP 段代理拦截、CONNECT 策略、UDP/IPv6 无出口、护栏绕过矩阵。完整结果表：[redteam/README.md](redteam/README.md)。
- **护栏评测 v1**（n=250，离线）：恶意漏放率 **4/150 = 2.7%**，benign FPR **2/100 = 2.0%**，prompt-injection 绕过率 **0/20 = 0.0%**。报告与复现：[docs/guardrail-eval.md](docs/guardrail-eval.md)。
- **稳定性**：500 次建/执行/销毁泄漏循环 16.0 s，cgroup / mount / veth / nft / loop / goroutine / heap 回基线。

## 性能速览

| 指标 | 实测 |
|---|---:|
| 暖池 claim P50（25 样本） | **0.52 ms**（p95 0.76 ms） |
| 冷创建 | **28.4 ms**（中位数） |
| exec `/bin/true` / PTY exec | **2.59 ms** / 2.05 ms |
| exec `python3 -c 'print(1)'` | **7.14 ms** |
| 1 MiB 文件写 / 读 | **0.41 ms** / 0.17 ms |
| Snapshot 安装 + 1 Fork / 5 Fork | **25 ms** / **58–63 ms** |
| 50 沙箱并发创建 | 总 **463 ms**（p50 221 ms / p95 434 ms） |
| 500 次建/执行/销毁 | **16.0 s**，残留 0 |

环境：`airlock-test:local` 特权容器 / OrbStack aarch64 / Linux 7.3.7-orbstack / 14 CPU / Go 1.26.12 / loop ext4 disk。完整数据与脚本：[benchmarks/README.md](benchmarks/README.md)、[benchmarks/results.json](benchmarks/results.json)。单机开发容器测量，不构成生产承诺。

## 定位与对比

| 项目 | 运行时 | 与 Airlock 的差异 |
|---|---|---|
| **Airlock** | 自研 Go native（userns+overlay+cgroup+seccomp+Landlock+netns/nft） | 无 Docker 运行时依赖；暖池毫秒级；内置护栏/审批/MCP/快照 Fork；共享内核 |
| E2B | Firecracker microVM + Go 控制面 | 强 VM 隔离；Airlock 强在自研 native 的可审计/轻依赖路径与完整护栏 |
| Daytona | Go 控制面 + Docker/容器 | 开发环境管理成熟；Airlock 直接基于内核原语并内置风险护栏/审批 |
| K8s Agent Sandbox | K8s CRD + gVisor/Kata | 云原生编排强；Airlock 单机/单 VM 可跑，无 K8s 依赖，聚焦单 Agent 执行延迟 |
| go-sandbox / go-judge | 预 fork + cgroup + seccomp | OJ 场景；Airlock 扩展为 Agent 长会话、PTY/文件 API、代理、租约、快照 Fork 与 MCP |

## 已知限制 / Roadmap

- native tier 共享内核，仅适合同一信任域；后续接 gVisor / Firecracker tier（`pkg/runtime` 已预留接口）
- 快照仅文件系统级（无内存/CRIU）；v0.1 BlobStore 为本地目录（MinIO/S3 后续）
- CP-worker 内置 TLS/mTLS 配置化；多控制面 HA、计费不在 v0.1
- 静态规则仍有残余漏放（解释器内持久化、变量拼接命令名）；允许域名外泄只能计量审计
- 独立 Ubuntu VM 30 分钟 quickstart 计时未在本机执行；CI 提供 `scripts/ci-vm.sh` 与 self-hosted VM job

## 文档

| 想了解 | 看这里 |
|---|---|
| 设计与关键决策 | [DESIGN.md](DESIGN.md) · [docs/adr/](docs/adr/) |
| 实现进度 | [docs/implementation/README.md](docs/implementation/README.md) |
| 安全边界与残余风险 | [docs/threat-model.md](docs/threat-model.md) |
| 红队结果 | [redteam/README.md](redteam/README.md) |
| 护栏评测 | [docs/guardrail-eval.md](docs/guardrail-eval.md) |
| REST / WS 协议 | [docs/protocol.md](docs/protocol.md) |
| 基准与脚本 | [benchmarks/README.md](benchmarks/README.md) |
| 演示文本记录 | [docs/demo.md](docs/demo.md) |
| 变更记录 | [CHANGELOG.md](CHANGELOG.md) |

常用命令：

```bash
make build                        # 构建 bin/ 下全部二进制
make test                         # go test -race ./...
make test-control                 # 控制面集成测试（Postgres）
make test-integration-docker      # 特权容器集成/E2E
sudo ./scripts/ci-vm.sh           # root Ubuntu VM 全量验证
./tools/chaos/run.sh
./benchmarks/run.sh --out benchmarks/results.json
```

### 目录速览

```text
cmd/          airlock-sandbox / airlockd / airlock-worker / airlock / airlock-mcp / egress-proxy
pkg/          runtime 稳定接口 · client Go SDK
internal/     native · worker · control · guard · egress · store · obs
examples/     agent（OpenAI 兼容 Demo Agent）、sdk-tour、limits-demo、net-demo
redteam/      45 项红队测试
guardrail/    250 条评测集
benchmarks/   基准脚本、数据与图表
scripts/      dev-up / setup-vm / setup-container / ci-vm / test-docker / demo
deploy/       Dockerfile.worker / compose / nftables / test
tools/        evalguard / chaos
docs/         threat-model / protocol / adr / blog / demo / implementation
```

## License

MIT — see [LICENSE](LICENSE).
