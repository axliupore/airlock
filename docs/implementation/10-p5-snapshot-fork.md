# 10 — P5 快照与 Fork（第 10 周）

对应 DESIGN.md：3.5、4.12、5.1 snapshot 接口。

## 目标

实现基于 overlayfs upper 层的文件系统快照与 CoW Fork：冻结一致窗口、归档 upper（含 whiteout/xattr）、BlobStore 存储、从快照批量创建 N 个沙箱、引用计数与 GC。

## 范围

- 做：snapshot API、freeze/sync/解冻、tar+zstd 上传、whiteout 还原、fork count 上限、本地层缓存、refcount/GC、压测。
- 不做：内存快照/CRIU、Firecracker/gVisor tier。

## 前置

- 完成 09；BlobStore 可用；沙箱 overlay upper 生命周期稳定。

## 产物

```
internal/native/snapshot/    # freeze、归档、解包、whiteout 还原
internal/store/blob/         # 本地实现 + manifest
internal/control/snapshot/   # API、fork、refcount 事务
cmd/airlock/snapshot...      # CLI 可选
scripts/demo/04-fork-parallel.sh  # 完成步骤 09 的 Fork 演示脚本并录制
benchmarks/fork/             # 1→N 压测脚本
```

## 实施步骤

1. **快照**
   - `POST /v1/sandboxes/{id}/snapshot {name?}` → 护栏简单允许 → 可选 init `sync` → 对会话父 cgroup `sb-<id>` 置 `cgroup.freeze=1`（覆盖整棵子树）等待生效。
   - worker 在宿主上下文对 upper 所在文件系统 `syncfs`；归档 upper：`tar --xattrs --xattrs-include='*' --acls --numeric-owner -C upper -cf - . | zstd`（只归档 upper，不包含 `work/`、`merged/`；loop 模式归档 `disk/upper`，fork 时新建 loop 镜像并建好 `disk/upper` 与 `disk/work` 后再解包；project quota 模式同样归档 upper 并在新的项目目录树中还原 upper/work）；计算 sha256 后按内容寻址写入 BlobStore `blobs/sha256/<hex>`，并写 `snapshots/<tenant>/<snapshot_id>/manifest.json`（upper digest、模板 manifest、大小、state=active）。
   - 解冻 `freeze=0`；说明只保证文件系统级一致、不保存进程内存。
2. **Whiteout 处理**
   - 保留 upper 中的 whiteout（字符设备 0/0 或 `userxattr` 形态）与 opaque xattr；解包/恢复快照层由 worker root 在宿主上下文完成（userns 内无法创建字符设备）。
   - 集成测试：删除文件 → 快照 → fork 后该文件仍不存在。
3. **Fork**
   - `POST /v1/snapshots/{id}/fork {count}`：校验配额（`count * 单实例` 写 `quota_reservations`）→ 仅 `state=active` 快照可 fork → 在 worker 批量创建沙箱：lower = 模板层 + 快照层，upper 新建空目录（共享只读 lower，overlay CoW）。
   - 恢复后的沙箱无运行中进程/内存，文档明确语义；结果返回 sandbox 列表。
   - 优化：worker 本地按层 digest 缓存解压目录；批量 fork 并行创建；`count` 上限按配额（如 10），同一快照并发 fork 请求限流（如每快照同时最多 2 个）。
4. **引用计数与 GC（删除状态机）**
   - `snapshots.refcount` = 活跃沙箱数 + 显式持有；fork/删除沙箱同事务条件更新增减（防负值/竞态）。
   - 删除是 tombstone：`active → deleting → deleted`，`deleting/deleted` 拒绝新的 fork/引用；`deleting` 且 refcount=0 且过宽限期 → 通知所有 worker 按 digest 清本地层缓存（离线 worker 下次 GC 处理，确认后）→ 无其他 manifest 引用时删 Blob `blobs/sha256/<hex>` → 删 manifest 行置 `deleted`；任一步失败保留 tombstone 由后台 GC 重试。
   - `GET/DELETE /v1/snapshots`；refcount>0 时拒绝或 `force`。
5. **压测与演示收尾**
   - 测量 1→N 延迟与文件一致性；`delete snapshot → blob GC` 断言。
   - 完成步骤 09 留下的 Fork 演示脚本（去掉桩逻辑）：真实快照后 fork 5 个沙箱跑不同参数，并录制 GIF/视频片段。

## 验证

```bash
go test -race ./...
make test-integration
# 快照恢复文件一致；删除文件后快照仍体现删除；fork 5 并行执行；删除快照后 Blob 回收
# deleting 状态的快照拒绝 fork；GC 中断重启后续跑；同一快照并发 fork 限流生效
# Fork 演示：./scripts/demo/04-fork-parallel.sh 去掉桩逻辑并产出录制素材
```

## 验收清单

- [x] 快照冻结/解冻不破坏正在运行的沙箱。
- [x] whiteout 与 xattr 正确保留并还原。
- [x] Fork N 个沙箱共享只读 lower、各自独立 upper，文件初始状态一致。
- [x] refcount 并发安全，降到 0 后按 `active→deleting→deleted` 回收 Blob 与本地缓存；deleting 快照拒绝 fork。
- [x] 1→N fork 延迟实测并记录（目标 ≤500ms）；同一快照并发 fork 限流生效，配额预留写入/回收正确。
- [x] 配额不足时 fork 返回 429。
- [x] `scripts/demo/04-fork-parallel.sh` 去掉桩逻辑，真实 fork 5 个沙箱并行跑不同参数并录制完成。

## 常见坑

- 只归档 `upper/`（不包含 `work/`、`merged/`；loop 模式为 `disk/upper`）；loop 模式下 fork 新建镜像时必须同时建好 `disk/upper` 与 `disk/work`（overlay 要求同一文件系统）；userns 内解包不能还原字符设备 whiteout，必须由宿主 root 做。
- fork 的每个沙箱仍需独立 init、cgroup、overlay 挂载；只共享只读 lower。
- 快照是文件系统级，不保证数据库等应用级事务一致；README 写明。
