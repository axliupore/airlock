#!/usr/bin/env bash
# Airlock one-command development quickstart.
#
# Linux VM (root): Postgres in Docker; airlockd, airlock-worker, CLI and agent
# built and run natively (worker requires root for cgroup v2/loop/userns).
#
# macOS / Docker Desktop: Postgres in Docker, airlockd + CLI run natively on
# the host, and ONLY the privileged worker runs in the split-worker-container
# profile (airlock-test image built from deploy/Dockerfile.worker). The worker
# entrypoint runs scripts/setup-container.sh first and reports kernel support.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
DEV_DIR="$ROOT/.dev"
mkdir -p "$DEV_DIR"
COMPOSE="$ROOT/docker-compose.yml"
PG_PORT="${AIRLOCK_POSTGRES_PORT:-15432}"
DSN="postgres://postgres:password@127.0.0.1:${PG_PORT}/airlock?sslmode=disable"
DEV_KEY="ak_dev_quickstart_00000000000000000000000000000000"
DEV_KEY_HASH="80bf3580c885e130f3aa5412c2339f2496ff02ec8366fc7aeadf763dea8f9f23"
WORKER_TOKEN="dev-worker-token"
WORKER_ID="w-dev-1"
CP_URL="http://127.0.0.1:8080"

envfile="$DEV_DIR/env.sh"
if [ "${1:-}" = "--down" ]; then
  echo "==> stopping host processes and compose services"
  for pf in "$DEV_DIR/airlockd.pid" "$DEV_DIR/worker.pid"; do
    if [ -f "$pf" ]; then
      pid="$(cat "$pf" 2>/dev/null || true)"
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null || true; fi
      rm -f "$pf"
    fi
  done
  docker compose -f "$COMPOSE" --profile worker-container down --remove-orphans >/dev/null 2>&1 || true
  echo "dev-up: stopped (Postgres volume preserved; use 'docker compose -f docker-compose.yml down -v' to wipe)"
  exit 0
fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "dev-up: missing $1" >&2; exit 1; }; }
need docker
need go
need curl

echo "==> building template rootfs (offline, first run only)"
if [ ! -f templates/python/build/manifest.json ]; then
  ./templates/python/build.sh
fi

echo "==> building binaries"
make build >/dev/null

echo "==> starting Postgres (compose, port ${PG_PORT})"
AIRLOCK_POSTGRES_PORT="$PG_PORT" docker compose -f "$COMPOSE" up -d postgres
for i in $(seq 1 60); do
  if docker compose -f "$COMPOSE" exec -T postgres pg_isready -U postgres -d airlock >/dev/null 2>&1; then break; fi
  sleep 1
  if [ "$i" -eq 60 ]; then echo "dev-up: Postgres did not become ready" >&2; exit 1; fi
done

if ! curl -fsS "$CP_URL/healthz" >/dev/null 2>&1; then
  echo "==> starting airlockd on :8080 (host)"
  mkdir -p "$DEV_DIR/state" "$DEV_DIR/blobs"
  nohup env AIRLOCK_DATABASE_URL="$DSN" AIRLOCK_WORKER_TOKEN="$WORKER_TOKEN" \
    ./bin/airlockd --listen 127.0.0.1:8080 --jwt-key "$DEV_DIR/state/jwt-ed25519.pem" \
    --blob-dir "$DEV_DIR/blobs" --reconcile-interval 2 > "$DEV_DIR/airlockd.log" 2>&1 &
  echo $! > "$DEV_DIR/airlockd.pid"
  for i in $(seq 1 40); do
    if curl -fsS "$CP_URL/healthz" >/dev/null 2>&1; then break; fi
    sleep 0.25
    if [ "$i" -eq 40 ]; then echo "dev-up: airlockd did not become healthy; see $DEV_DIR/airlockd.log" >&2; exit 1; fi
  done
fi

echo "==> seeding dev tenant/API key/template metadata"
docker compose -f "$COMPOSE" exec -T postgres psql -U postgres -d airlock -v ON_ERROR_STOP=1 >/dev/null <<SQL
INSERT INTO tenants (id, name) VALUES ('t1', 'dev tenant') ON CONFLICT (id) DO NOTHING;
INSERT INTO api_keys (id, tenant_id, key_hash, scopes)
VALUES ('key_dev_quickstart', 't1', '${DEV_KEY_HASH}', ARRAY['sandbox:rw','approval:write','audit:read','admin'])
ON CONFLICT (id) DO NOTHING;
INSERT INTO templates (name, version, manifest)
VALUES ('python', '3.12-v1', '{"name":"python","version":"3.12-v1","workdir":"/workspace","env":{"PATH":"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root","LANG":"C.UTF-8"},"resources":{"cpu_milli":1000,"memory_bytes":134217728,"pids_limit":64,"disk_bytes":67108864}}'::jsonb)
ON CONFLICT (name, version) DO NOTHING;
INSERT INTO tenant_quotas (tenant_id, quotas)
VALUES ('t1', '{"max_sandboxes":20,"max_vcpu_milli":16000,"max_memory_bytes":17179869184,"max_snapshots":100,"max_snapshot_bytes":10737418240,"egress_bytes_per_day":1073741824,"exec_per_min":10000}'::jsonb)
ON CONFLICT (tenant_id) DO NOTHING;
SQL

MODE="native"
if [ "$(uname -s)" = "Linux" ] && [ "$(id -u)" = "0" ]; then
  if [ ! -f "$DEV_DIR/worker.pid" ] || ! kill -0 "$(cat "$DEV_DIR/worker.pid" 2>/dev/null || echo 0)" 2>/dev/null; then
    echo "==> starting native airlock-worker (root on Linux)"
    mkdir -p /run/airlock /sys/fs/cgroup/airlock.slice "$DEV_DIR/templates"
    ln -sfn "$ROOT/templates/python/build" "$DEV_DIR/templates/python"
    nohup ./bin/airlock-worker --worker-id "$WORKER_ID" --state-dir /run/airlock \
      --enrollment-secret-file "$DEV_DIR/state/worker-enrollment.secret" \
      --cgroup-root /sys/fs/cgroup/airlock.slice --init-binary "$ROOT/bin/airlock-sandbox" \
      --templates-dir "$DEV_DIR/templates" --listen 127.0.0.1:9091 --endpoint http://127.0.0.1:9091 \
      --control-url "$CP_URL" --worker-token "$WORKER_TOKEN" --disk-mode loop --overlay-mode init \
      --cpu-milli 16000 --memory-bytes 17179869184 --max-sandboxes 100 --warm python=1 > "$DEV_DIR/worker.log" 2>&1 &
    echo $! > "$DEV_DIR/worker.pid"
  fi
  WAIT_WORKER_ID="$WORKER_ID"
else
  MODE="split-worker-container"
  echo "==> starting privileged worker container (compose profile worker-container)"
  AIRLOCK_WORKER_ID="$WORKER_ID" AIRLOCK_CONTROL_URL="http://host.docker.internal:8080" \
  AIRLOCK_WORKER_ENDPOINT="http://127.0.0.1:9091" AIRLOCK_WORKER_TOKEN="$WORKER_TOKEN" \
  AIRLOCK_TEMPLATE_DIR="$ROOT/templates/python/build" \
    docker compose -f "$COMPOSE" --profile worker-container up -d --build worker
  WAIT_WORKER_ID="$WORKER_ID"
fi

echo "==> waiting for worker registration/heartbeat"
for i in $(seq 1 80); do
  state="$(docker compose -f "$COMPOSE" exec -T postgres psql -U postgres -d airlock -tA -c "SELECT state FROM workers WHERE id='${WAIT_WORKER_ID}'" 2>/dev/null | tr -d '[:space:]' || true)"
  if [ "$state" = "online" ]; then break; fi
  if [ "$MODE" = "native" ] && [ -f "$DEV_DIR/worker.pid" ] && ! kill -0 "$(cat "$DEV_DIR/worker.pid")" 2>/dev/null; then
    echo "dev-up: native worker exited; see $DEV_DIR/worker.log" >&2
    tail -30 "$DEV_DIR/worker.log" >&2 || true
    exit 1
  fi
  sleep 0.5
  if [ "$i" -eq 80 ]; then
    echo "dev-up: worker did not come online (mode=$MODE); check $DEV_DIR/worker.log or docker compose logs worker" >&2
    exit 1
  fi
done

cat > "$envfile" <<ENV
export AIRLOCK_URL="$CP_URL"
export AIRLOCK_API_KEY="$DEV_KEY"
export AIRLOCK_WORKER_TOKEN="$WORKER_TOKEN"
export AIRLOCK_DATABASE_URL="$DSN"
export AIRLOCK_POSTGRES_PORT="$PG_PORT"
ENV

echo
echo "Airlock is up (mode=$MODE)."
echo "  source $envfile"
echo "  ./bin/airlock approvals ls"
echo "  ./bin/airlock-agent --demo data-analysis --out scripts/demo/out/data-analysis"
echo "  ./scripts/demo/injection-block.sh"
echo "  ./scripts/demo/approval-flow.sh"
echo "  ./scripts/demo/04-fork-parallel.sh"
echo "Stop with: ./scripts/dev-up.sh --down"
