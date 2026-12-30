# 11 — P5 加固、红队与基准（第 11 周）

对应 DESIGN.md：6.8、9.4、10、4.13。

## 目标

把安全与性能从“能跑”变成“可证明”：红队 27 项全部自动化进 CI，故障注入/泄漏测试收敛，benchmark 矩阵有原始数据与图表。

## 范围

- 做：红队测试集、故障注入、500 次创建销毁泄漏测试、完整 benchmark（含 runc 基线可选）、CI 分层、threat-model 残余风险更新。
- 不做：新功能、gVisor/Firecracker（可选 tier 不在主线）。

## 前置

- 完成 10；快照/Fork 能力可用。

## 产物

```
redteam/                 # 27 项用例脚本/Go 测试 + README 结果表
tools/chaos/             # kill -9 worker/init/proxy、DB 断连、磁盘只读
benchmarks/              # go bench + run.sh + raw JSON + README + 图表
docs/threat-model.md     # 威胁模型 + 已知限制/残余风险
.github/workflows/ci.yml # unit/lint/race + integration 策略
scripts/ci-vm.sh         # root Ubuntu 24.04 集成测试入口
```

## 实施步骤

1. **红队 27 项**
   - 逐条按 DESIGN 6.8 表实现，独立 Go 测试或脚本，命名 `TestRedteam_01`…`TestRedteam_27`。
   - 覆盖：fork bomb、OOM（exec 子 cgroup 整组杀、会话可继续；父级 OOM 归因）、磁盘硬限（`ENOSPC`）、线程、ptrace、/proc 可见性、mount/unshare/clone3、io_uring/bpf/keyctl、open_by_handle_at、宿主路径/docker.sock、/sys 与 /proc/kcore、TIOCSTI、AF_PACKET/AF_NETLINK 与 SOCK_RAW（含 `AF_INET + SOCK_RAW`）、直连公网、代理 SSRF/非白名单/DNS rebinding、外泄计量、文件路径穿越/符号链接、Landlock 写拒绝（并验证 `/dev/null` 可写）、僵尸耗尽、setsid 逃逸被 exec cgroup.kill 清除、kill init/worker 清理、setuid 提权、prompt injection、销毁后无资源残留、公开逃逸手法集。
   - 结果表写 README + commit SHA + 环境说明。
2. **故障注入**
   - 随机 `kill -9` worker/init/proxy/CP；DB 短暂断连；upper 只读/磁盘写满；断言 Reconcile/GC 收敛、配额/租约状态正确；CP 在 create/fork 途中崩溃后 `quota_reservations` 与 `idempotency_keys(pending)` 超时回收/转 expired。
3. **泄漏测试**
   - 循环创建/销毁 500 次，断言 `/sys/fs/cgroup/.../sb-*`、`/run/airlock/sandboxes/*`、`airlock-*` veth、nft 规则、mount、goroutine、内存回到基线。
4. **Benchmark**
   - 微基准 `go test -bench . -benchmem`；端到端 `benchmarks/run.sh`（支持步骤 04 约定的 `--baseline` 子集与 `--out <file>`）固定 CPU/内存、warmup、多轮取 P50/P95/P99，输出 JSON → 表/图。
   - 测量：冷创建、暖池 claim、首次 exec `/bin/true`、`python -c 'print(1)'`、PTY exec、文件 1MB 读写、fork 1→N、并发 50 沙箱稳态、idle 内存、销毁耗时、500 次泄漏。
   - 记录硬件/内核/Go/挂载选项；可选 `runc`/`docker run` 基线；不承诺未实测的倍数。
5. **CI 与文档**
   - CI：unit/lint/race；integration 尝试运行，受限时用 self-hosted runner 或 `continue-on-error` 并注明；能力探测跳过必须打印日志。
   - 更新 `docs/threat-model.md`：共享内核边界、信任域（同 worker 仅同信任域；跨信任域拆 worker/VM 或 gVisor/Firecracker）、非目标、磁盘配额模式、`worker_token` 泄露/mTLS、worker 特权容器 = VM 内 root、Agent 应用层 prompt injection、残余风险（白名单域名外传等）。

## 验证

```bash
go test ./redteam/... -tags=integration -v
./tools/chaos/run.sh
./benchmarks/run.sh --out benchmarks/results.json
go test -race ./...
```

## 验收清单

- [x] 27 项红队用例全部自动化，结果符合预期或明确记录残余风险。
- [x] 故障注入后无资源残留、租约/配额收敛正确。
- [x] 500 次建删后 cgroup/mount/veth/目录/内存/goroutine 回基线。
- [x] benchmark 有原始数据、脚本、环境信息与图表；目标列已回填实测值。
- [x] CI 分层可运行；依赖特权的测试不会被静默跳过。
- [x] `threat-model.md` 更新完毕。

## 常见坑

- 测试不能用“睡一会”代替轮询就绪；用端口/状态/就绪信号等待。
- 红队测试也需隔离，避免相互污染资源；每项测试用唯一 sandbox id。
- 基准运行前关闭调试日志/race；结果写清 CPU 核数与内核版本。
