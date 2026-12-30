# deploy/

预留部署目录。后续里程碑将在此放置：

- `Dockerfile.worker`（privileged worker 容器 profile）
- `docker-compose.yml`（worker + Postgres + 可选 MinIO）
- `systemd/airlock-worker.service`
- `nftables/` 示例规则

当前包含：

- `test/Dockerfile`：开发/CI 用集成测试容器（Go + e2fsprogs + util-linux），
  配合 `scripts/test-docker.sh` 在 macOS/Windows 上以 `--privileged
  --cgroupns=host` 运行 root 专属的集成测试。生产运行期不依赖 Docker。
