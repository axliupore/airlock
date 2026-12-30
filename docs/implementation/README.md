# Airlock 实现文档索引

本目录把 [DESIGN.md](../../DESIGN.md) 拆成可按顺序执行的 12 份实现任务书。每份文档对应一个里程碑，完成后勾选验收清单再进入下一份；`DESIGN.md` 是唯一设计事实源，如实现中发现设计需要调整，先改设计并记录到 `docs/adr/`。

## 使用方式

1. 从当前未完成的第一份文档开始，不要跳步；每份文档的「前置」列出必须先完成的步骤。
2. 按文档的「实施步骤」逐项完成，每个可运行阶段都补测试，不把测试留到第 11 周。
3. 完成「验收清单」全部勾选项，并跑通给出的验证命令。
4. 在本页进度表勾选对应步，再提交/继续下一步。

## 环境基线

- 开发/运行：Ubuntu 24.04 x86_64，内核 ≥ 6.8，cgroup v2，root 运行 worker（P0 先验证并记录）。
- Go 1.26+（CI/Dockerfile 与 README 同基线；`SysProcAttr.UseCgroupFD/CgroupFD` 需要）。
- Postgres 16（本地或 docker-compose）；Blob 先用本地目录，可选 MinIO。
- 运行期不依赖 Docker；Docker 仅用于离线构建模板 rootfs。Mac/Windows 开发时只有 `airlock-worker` 跑在 Docker Desktop 的 Linux VM 里（privileged worker profile，见 DESIGN 2.4/11），`airlockd`/Postgres/CLI/MCP 在宿主机原生运行。

## 进度表

- [x] 01 — P0 探索与地基（第 1 周）
- [x] 02 — P1 引擎 v0（第 2 周）
- [x] 03 — P1 资源限制与系统调用过滤（第 3 周）
- [x] 04 — P2 会话协议与暖池（第 4 周）
- [x] 05 — P3 控制面一：存储、API、worker 注册（第 5 周）
- [x] 06 — P3 控制面二：调度、租约、Reconcile、WS exec（第 6 周）
- [x] 07 — P3 网络与出口管控（第 7 周）
- [x] 08 — P4 风险护栏与审批（第 8 周）
- [x] 09 — P4 MCP 与 Demo Agent（第 9 周）
- [x] 10 — P5 快照与 Fork（第 10 周）
- [x] 11 — P5 加固、红队与基准（第 11 周）
- [ ] 12 — P6 发布与包装（第 12 周；README/文档/GIF/博客/基准已完成，干净 Linux VM 计时与 git tag 待发布环境执行）

## 文档索引

| 步骤 | 文档 | 对应 DESIGN 章节 | 主要产物 |
|---|---|---|---|
| 01 | [01-p0-foundation.md](01-p0-foundation.md) | 4.1–4.2、11 | 仓库骨架、VM 能力探测、最小 sandbox 原型 |
| 02 | [02-p1-engine-v0.md](02-p1-engine-v0.md) | 4.2–4.3、4.8、8.1–8.2 | `pkg/runtime` 接口、`__init`/`__exec`、单次 exec |
| 03 | [03-p1-resources-seccomp.md](03-p1-resources-seccomp.md) | 4.4–4.6、附录 A.3 | cgroup 限额、纯 Go seccomp BPF、Landlock、加固 |
| 04 | [04-p2-session-warmpool.md](04-p2-session-warmpool.md) | 4.7–4.10、4.13 | PID 1 reaper、per-exec cgroup、PTY、文件 API、暖池、benchmark v0、清理 |
| 05 | [05-p3-controlplane-storage-api.md](05-p3-controlplane-storage-api.md) | 3.4–3.5、5.1、5.5 | 迁移与存储、租户/API Key、sandbox CRUD |
| 06 | [06-p3-scheduler-lease-ws.md](06-p3-scheduler-lease-ws.md) | 5.1–5.4、5.6、附录 D | 调度器、租约 fencing、Reconcile、配额、WS exec |
| 07 | [07-p3-network-egress.md](07-p3-network-egress.md) | 4.11、6.6 | netns/veth/nftables、egress proxy、SSRF 防护 |
| 08 | [08-p4-guardrails-approval.md](08-p4-guardrails-approval.md) | 6.1–6.5、6.8 | AST 静态规则、策略 YAML、LLM 审查、审批流 |
| 09 | [09-p4-mcp-demo.md](09-p4-mcp-demo.md) | 6.7、12.1 | MCP server、Demo Agent、三个演示脚本 + Fork 演示桩 |
| 10 | [10-p5-snapshot-fork.md](10-p5-snapshot-fork.md) | 3.5、4.12 | 内容寻址层、overlay 快照、Fork、引用计数/删除状态机、Fork 演示录制 |
| 11 | [11-p5-hardening-benchmark.md](11-p5-hardening-benchmark.md) | 6.8、9.4、10 | 红队 27 项进 CI、故障注入、泄漏测试、benchmark |
| 12 | [12-p6-release.md](12-p6-release.md) | 12、13 | README、threat-model、博客、ADR、v0.1 |

## 每份文档的固定结构

- **目标**：这一阶段结束时系统能做什么。
- **范围**：做与不做，避免范围蔓延。
- **前置**：依赖的步骤与需要先验证的环境能力。
- **产物**：需要新增/修改的目录与文件。
- **实施步骤**：按顺序执行的最小任务。
- **验证**：命令、测试与预期结果。
- **验收清单**：全部勾选才算完成。

## 统一约定

- 测试分两层：`go test ./...` 跑普通单测；`integration` build tag 跑需要 Linux root 的测试，统一入口 `make test-integration`。
- 所有特权测试都要显式探测内核能力；不支持时 `t.Skip` 并打印原因，不得静默通过。
- 所有外部请求带 `X-Request-Id`；所有 worker/CP 内部变更走事务 + 条件更新。
- 不确定的数字先留空，实测后回填 `benchmarks/README.md`，不要先写宣传数字。
