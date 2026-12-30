# 12 — P6 发布与包装（第 12 周）

对应 DESIGN.md：12、13、9.2 P6。

## 目标

把项目整理成陌生人能在干净 Linux VM 上 30 分钟跑通的 v0.1：完整 README、威胁模型、协议与 ADR、博客、演示视频和 release tag。

## 范围

- 做：README 定稿、quickstart 验证、文档收口、视频/GIF、v0.1 tag。
- 不做：新功能开发；未完成项写入 roadmap。

## 前置

- 完成 11；红队/基准/泄漏测试数据齐全。

## 产物

```
README.md                  # 定稿（按 DESIGN 12.1 结构）
docs/threat-model.md
docs/protocol.md
docs/adr/*.md
docs/guardrail-eval.md
benchmarks/README.md
deploy/Dockerfile.worker / docker-compose.yml
docs/demo.mp4 / demo.gif
CHANGELOG.md
v0.1 tag
```

## 实施步骤

1. **README 定稿**
   - 结构：一句话 → 30s GIF → 架构图 → 特性 → quickstart（Linux VM 一键脚本/docker-compose）→ 演示 → 安全模型与红队结果表 → benchmark 图 → 与 E2B/Daytona/K8s Agent Sandbox/go-sandbox 对比 → roadmap → 设计文档/博客/ADR 链接。
   - 所有数字来自实测并注明环境；没有实测的写“待测”或不写。
2. **Quickstart 验证**
   - 新建干净 Ubuntu 24.04 VM（≥2–4 核），按 README 从零执行 `scripts/setup-vm.sh` 和 demo；记录耗时与踩坑，修掉缺失步骤。
   - `docker-compose` 仅起 postgres/minio/airlockd，worker/proxy 用 systemd 直跑。
   - 另在 macOS Docker Desktop 上验证 split-worker-container profile：宿主机原生跑 `airlockd`+Postgres+CLI，仅 `docker compose up worker`（privileged，含 `scripts/setup-container.sh` 自检），确认 AArch64 seccomp、cgroup/overlay/tmpfs upper/nftables 全部通过；记录不支持的能力与降级点。
3. **文档收口**
   - `docs/protocol.md` 与 4.8/附录 B 同步；`docs/adr/` 补齐所有偏离设计的决定；`docs/threat-model.md` 定稿；护栏评测结果归档。
   - 清理 TODO/FIXME，检查 DESIGN 与实现差异并回写设计或标注。
4. **宣传素材**
   - 录 30 秒演示（数据分析 + 注入被拦 + 审批），上传视频/生成 GIF。
   - 至少两篇博客：Linux 沙箱从零实现（含纯 Go seccomp + Landlock）、暖池/快照 Fork 与 benchmark（或风险护栏工程化；时间够再拆第 3 篇）。
5. **发布**
   - `git tag v0.1`；写 release notes；确认 LICENSE、CI 徽章、issue 模板。

## 验证

```bash
./scripts/setup-vm.sh
./scripts/dev-up.sh
# 在干净 VM 按 README 跑通 demo；30 分钟内完成
git tag -l 'v0.1'
```

## 验收清单

- [ ] 干净 Linux VM 按 README 可在 30 分钟内跑通 demo；macOS Docker Desktop 的 split-worker-container quickstart 跑通。
- [x] README 包含架构、demo、安全模型、红队表、benchmark、对比、roadmap。
- [x] `threat-model.md`、`protocol.md`、ADR、护栏评测报告齐全。
- [x] 视频/GIF 与至少两篇博客完成。
- [ ] v0.1 tag 与 release notes 发布。
- [x] 所有对外数字均可复现（脚本+环境说明）。

## 常见坑

- 不要用本机缓存/隐藏环境变量才能跑通 quickstart；在干净 VM 验证。
- 测试结果表要绑定 commit SHA，避免代码变化后数据对不上。
- 演示素材避免出现真实 API key/token。
