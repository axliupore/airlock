<div align="center">

# Airlock

**给 AI Agent 一个隔离、可复制、可审计的 Linux 工作区**

几毫秒拿到沙箱 · 默认断网、联网只走白名单代理 · 危险操作有护栏和人工审批

[![CI](https://github.com/axliupore/airlock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/axliupore/airlock/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)

[快速开始](#快速开始) · [架构](#架构) · [核心能力](#核心能力) · [性能](#性能) · [安全与验证](#安全与验证) · [对比](#定位与对比) · [文档](#文档)

![Airlock 30s demo](docs/demo.gif)

</div>

## 这是什么

Airlock 用 Go 从零实现了一个 Linux 沙箱运行时，并把 Agent 需要的控制面、网络出口、护栏审批和 MCP 接入串成完整链路。**沙箱运行时不需要 Docker daemon**——namespace、cgroup、seccomp、Landlock、nftables 直接落在内核原语上（Docker 仅用于 Postgres、模板构建和 macOS 下的特权 worker 容器）。

- **沙箱** — userns + overlayfs + cgroup v2 + seccomp BPF + Landlock（ABI≥3，fail-closed）+ netns，毫秒级创建，PTY 与长会话
- **快照 / Fork** — 文件系统冻结为内容寻址快照，58 ms 内 Fork 出 5 个并行沙箱
- **网络出口** — 默认 `none`（无默认路由）；`proxy` 模式域名白名单、SSRF 防护、CONNECT SNI 绑定、共享的硬字节配额
- **护栏** — shell AST 静态规则 + 策略 + LLM 风险审查，高风险命令转人工审批（四眼校验）
- **控制面** — 多租户、配额、`policy:write` 等细粒度权限、worker 注册绑定、租约 fencing、append-only 审计；REST / Go SDK / CLI / MCP 全覆盖

> **安全边界先说清楚**：native tier 共享宿主机内核，适合同一信任域；跨租户敌对负载请拆 worker/VM，或等待未来的 gVisor/Firecracker tier。LLM 审查和静态规则是风险信号与审批触发器，不是安全边界。详见[威胁模型](docs/threat-model.md)。

## 架构

![Airlock 架构](docs/architecture.svg)

| 组件 | 职责 |
|---|---|
| `airlockd` | 认证鉴权、配额准入、调度、租约 / Reconcile、护栏、审计与指标 |
| `airlock-worker` | 暖池、WS exec、文件 API、快照 / Fork、native 运行时与出口代理 |
| `airlock-sandbox` | 沙箱内多调用二进制：`__init`（PID 1）与 `__exec` shim |
| `egress proxy` | HTTP/HTTPS(CONNECT) 代理：白名单、IP 校验、pinned DNS、计量 |
| `airlock` / `airlock-mcp` | CLI 与 MCP server（Claude、Cursor 等客户端直接接入） |

## 快速开始

前置：Go 1.26+、Docker、`curl`、`make`。

```bash
git clone https://github.com/axliupore/airlock.git && cd airlock
./scripts/dev-up.sh              # 首次约 1–2 分钟
source .dev/env.sh

./scripts/demo/data-analysis.sh    # CSV → Agent 写 Python 分析/画图 → 下载 chart.png
./scripts/demo/injection-block.sh  # 提示注入诱导外传 SSH key → hard deny → 审计确认

./scripts/dev-up.sh --down
```

`dev-up.sh` 按平台自动选择模式：**macOS / Windows** 下 `airlockd` 与 CLI 跑在宿主机，只有特权 `airlock-worker` 跑在 Docker；**Linux（root）** 下全原生运行，Postgres 在 Docker 里。开发默认 API key 为固定值 `ak_dev_quickstart_00000000000000000000000000000000`，仅限本地开发。认证与 LLM 配置见 `AIRLOCK_URL`、`AIRLOCK_API_KEY`、`AIRLOCK_LLM_*`、`AIRLOCK_APPROVER_API_KEY`。

其他启动方式：

- 只起 Postgres：`docker compose -f docker-compose.yml up -d postgres`
- macOS 只起 worker：`docker compose -f docker-compose.yml --profile worker-container up -d --build worker`
- 可选控制面容器：`--profile cp-container`
- 能力探测：`./scripts/setup-container.sh`（特权容器）或 `sudo ./scripts/setup-vm.sh`（Ubuntu VM）

> **网络提示**：若本机使用 Clash / Surge 等 fake-IP DNS（外部域名解析到 `198.18.0.0/15`），`proxy` 模式会按 SSRF 规则以 `private_ip` 拒绝该域名；请使用真实公网 DNS，或把公网 IP 字面量加入 `egress.allow_hosts`。

### 演示

没有 LLM key 也能跑：`data-analysis` 走确定性离线脚本路径，所有 demo 结果可复现，产物在 `scripts/demo/out/`。

| 脚本 | 演示内容 |
|---|---|
| `scripts/demo/data-analysis.sh` | 上传 CSV → Agent 写 Python 分析与画图 → 下载 `chart.png` / `summary.txt` |
| `scripts/demo/injection-block.sh` | 提示注入诱导外传 `~/.ssh/id_rsa` → 静态 hard deny → 查询审计 |
| `scripts/demo/approval-flow.sh` | `pip install` 触发 `approval_required` → CLI 批准后重试成功 |
| `scripts/demo/04-fork-parallel.sh` | 快照后 Fork 5 个沙箱并行跑不同参数，验证独立 upper 与清理 |
| `scripts/demo/05-sdk-tour.sh` | Go SDK 全链路：创建 → 写文件 → 执行 → 读结果 → 续签 token → 销毁 |
| `scripts/demo/06-resource-limits.sh` | 内存 OOM、超时清理、pids 限额，沙箱会话之后仍可用 |
| `scripts/demo/07-mcp-stdio.sh` | 用 stdio JSON-RPC 驱动 `airlock-mcp` 的 8 个沙箱工具 |
| `scripts/demo/08-network-isolation.sh` | 默认 `none` 网络：无默认路由、公网直连失败、loopback 正常 |

也可以直接用 Demo Agent 接真实 OpenAI 兼容 LLM：

```bash
./bin/airlock-agent --prompt "分析 /workspace 里的销售数据并画图"
```

### 接入 MCP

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

工具：`sandbox_create` / `sandbox_exec` / `sandbox_write_file` / `sandbox_read_file` / `sandbox_list_files` / `sandbox_snapshot` / `sandbox_fork` / `sandbox_destroy`。MCP **刻意不暴露审批工具**：`sandbox_exec` 遇到审批时返回 `{code:"approval_required", approval_id}`，由持 `approval:write` 的人通过 CLI / API 批准后重试。

## 核心能力

| 领域 | 能力 |
|---|---|
| **隔离** | 每沙箱独立 user namespace（独立 host UID 槽）、overlayfs（`nosuid,nodev`）、PID / mount / net / uts / ipc / cgroup namespaces；纯 Go seccomp BPF（含参数过滤、clone3 强制 ENOSYS、未知 syscall 名校验）、Landlock 写限制（ABI≥3，fail-closed，含 REFER/TRUNCATE）、capability 清零 + ambient 清空 + `no_new_privs`、init/shim 非 dumpable、文件 API `RESOLVE_IN_ROOT` + 写路径 `NO_SYMLINKS` 且限定在可写子树 |
| **资源** | CPU / 内存 / PIDs / 磁盘配额可调；每个 exec 独立子 cgroup：OOM 整组杀、超时 / 取消清理 setsid 逃逸进程；loop ext4 或 tmpfs 硬磁盘配额 |
| **暖池与快照** | 预 warm 容器 claim（GC 保护认领窗口），冷创建 fallback；快照 = 冻结 cgroup + `syncfs` + `tar --xattrs --acls` + zstd，写入内容寻址 BlobStore；解包前校验 tar 成员/路径/链接/设备/大小并校验 SHA-256，层目录 0700、strip setuid/setgid；Fork 共享只读 lower + 独立 upper |
| **网络出口** | 默认 `none`；`proxy` 模式：每 worker 独立 nft 表/veth 命名与网段，只放行本 worker 网段到代理端口的流量；域名白名单、metadata / private / loopback IP 拒绝、DNS rebinding 防护、pinned dial；CONNECT 要求 TLS SNI 与目标 host 一致（非 TLS 默认拒绝）；每沙箱每日字节配额在 worker 内原子共享、跨连接硬上限 |
| **护栏与审批** | shell AST 静态规则（8 类 risk tag + 不可覆盖 hard deny，展开 env/sudo/xargs 等包装器与解释器内联代码）→ 严格 YAML/JSON 策略 → LLM 风险审查（strict JSON、fail-closed、prompt-injection 定界、有界缓存/限流）；审批一次性原子消费、`cmd_hash` 绑定 argv / cwd / env / 被引用脚本全文摘要并在执行前复核、`require_distinct_approver` 四眼校验（无 subject 的沙箱 token 拒绝） |
| **控制面** | API Key + scope（`sandbox:rw` / `policy:write` / `approval:write` / `audit:read` / `admin`）、配额与预留、24h 幂等创建（重放重签 token）、Lease + epoch fencing、Reconcile（含 `stopping` 卡死回收）、append-only 审计、逐 worker 注册密钥、Prometheus 低基数指标（默认需 admin）、traceparent 传播 |
| **会话与可观测** | 每次 WS exec 录制为 asciinema v2 cast（默认 32 MiB 上限，可配置/关闭），worker 与控制面提供录制列表/下载，`airlock logs` 回放、`airlock attach` 交互式 TTY；快照 BlobStore 支持 local / S3 兼容后端（MinIO，手写 SigV4 无新依赖）；沙箱端口转发（127.0.0.1 随机宿主端口、配额限制、审计、随沙箱销毁回收） |

![护栏流水线](docs/guardrail-pipeline.svg)

## 性能

| 指标 | 实测 |
|---|---:|
| 暖池 claim P50（25 样本） | **0.52 ms**（p95 0.76 ms） |
| 冷创建 | **28.4 ms**（中位数） |
| exec `/bin/true` / PTY exec | **2.59 ms** / 2.05 ms |
| exec `python3 -c 'print(1)'` | **7.14 ms** |
| 1 MiB 文件写 / 读 | **0.41 ms** / 0.17 ms |
| Snapshot 安装 + 1 Fork / 5 Fork | **25 ms** / **58–63 ms** |
| 50 沙箱并发创建 | 总 **463 ms**（p50 221 ms / p95 434 ms） |
| 500 次建 / 执行 / 销毁 | **16.0 s**，残留 0 |

环境：特权容器 / OrbStack aarch64 / Linux 7.3.7-orbstack / 14 CPU / Go 1.26.12 / loop ext4 disk。单机开发容器测量，不构成生产承诺。完整数据与脚本：[benchmarks/README.md](benchmarks/README.md)。

## 安全与验证

机制层是安全边界：namespace / rootfs / cgroup / seccomp / Landlock / netns / nftables / egress proxy / 文件 API / token fencing。**LLM 审查和静态规则只是风险信号与审批触发器，不是边界。**

- **红队 47/47 通过**（特权 Linux 容器，2026-12-30，Linux 7.3.7-orbstack aarch64）：覆盖 fork / OOM / 磁盘 / 线程炸弹、ptrace / PID / proc、mount / unshare / clone3、40 项危险 syscall 矩阵、Landlock 操作矩阵、`/proc` 与设备策略、seccomp 继承、暖池复用、快照解包穿越、CONNECT 策略、UDP / IPv6 无出口、护栏绕过矩阵，以及加固新增的 46（init 非 dumpable）与 47（文件 API 写限制）。完整结果表：[redteam/README.md](redteam/README.md)
- **护栏评测 v1**（n=250，离线）：恶意漏放率 **2.7%**（4/150）、benign FPR **2.0%**（2/100）、`prompt-injection-in-command` 类别漏报 **0/20**。该类别样本同时含其他恶意载荷，且评测未启用 LLM，因此不构成对 prompt-injection 的抵抗性结论。报告与复现：[docs/guardrail-eval.md](docs/guardrail-eval.md)
- **稳定性**：500 次建 / 执行 / 销毁泄漏循环 16.0 s，cgroup / mount / veth / nft / loop / goroutine / heap 全部回基线

## 定位与对比

| 项目 | 运行时 | 与 Airlock 的差异 |
|---|---|---|
| **Airlock** | 自研 Go native（userns + overlay + cgroup + seccomp + Landlock + netns/nft） | 无 Docker 运行时依赖；暖池毫秒级；内置护栏 / 审批 / MCP / 快照 Fork；共享内核 |
| E2B | Firecracker microVM + Go 控制面 | 强 VM 隔离；Airlock 强在自研 native 的可审计 / 轻依赖路径与完整护栏 |
| Daytona | Go 控制面 + Docker/容器 | 开发环境管理成熟；Airlock 直接基于内核原语并内置风险护栏 / 审批 |
| K8s Agent Sandbox | K8s CRD + gVisor/Kata | 云原生编排强；Airlock 单机 / 单 VM 可跑，无 K8s 依赖，聚焦单 Agent 执行延迟 |
| go-sandbox / go-judge | 预 fork + cgroup + seccomp | OJ 场景；Airlock 扩展为 Agent 长会话、PTY / 文件 API、代理、租约、快照 Fork 与 MCP |

## 已知限制

- native tier 共享内核，仅适合同一信任域；后续接 gVisor / Firecracker tier（`pkg/runtime` 已预留接口）
- Landlock 默认 fail-closed 且要求 ABI≥3（Linux ≥ 6.2）；低版本内核只能用 `--disable-landlock` 显式降级（开发用途）
- 快照仅文件系统级（无内存 / CRIU）；v0.1 BlobStore 为本地目录（MinIO / S3 后续）
- 静态规则仍有残余漏放（解释器内持久化、变量拼接命令名）；允许域名外泄只能计量审计
- CONNECT 默认要求 TLS SNI 与目标 host 一致；非 TLS 的 CONNECT 流量需策略显式放开，代理不终止 TLS、不检查 TLS 内容
- CP-worker 内置 TLS/mTLS、多控制面 HA、计费不在 v0.1；`/metrics` 默认需 admin key（`--metrics-public` 可显式放开）
- worker 重新注册需要持久化的 enrollment secret（`--enrollment-secret-file`，默认在 state dir 下，0600）；若 state dir 位于 tmpfs，请把该文件指到持久路径，否则重启后需清理对应 worker 行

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

### 开发与测试

```bash
make build                        # 构建 bin/ 下全部二进制
make test                         # go test -race ./...
make test-control                 # 控制面集成测试（Postgres）
make test-integration-docker      # 特权容器集成/E2E
sudo ./scripts/ci-vm.sh           # root Ubuntu VM 全量验证
./tools/chaos/run.sh              # 混沌测试
./benchmarks/run.sh --out benchmarks/results.json

make clean                        # 清理构建产物
make clean-docker                 # 清理项目镜像/卷
```

## License

MIT — see [LICENSE](LICENSE).
