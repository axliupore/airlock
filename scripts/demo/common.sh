#!/usr/bin/env bash
# Shared helpers for Airlock demo scripts (bash 3.2 compatible).
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AGENT_BIN="${AIRLOCK_AGENT_BIN:-$ROOT/bin/airlock-agent}"

run_agent() {
  if [ -x "$AGENT_BIN" ]; then
    "$AGENT_BIN" "$@"
  else
    (cd "$ROOT" && go run ./examples/agent "$@")
  fi
}

require_api_env() {
  : "${AIRLOCK_API_KEY:?AIRLOCK_API_KEY must be set (API key with sandbox:rw; audit:read for demos)}"
  export AIRLOCK_URL="${AIRLOCK_URL:-http://127.0.0.1:8080}"
}
