#!/usr/bin/env bash
# Demo 7: drive airlock-mcp over stdio JSON-RPC: initialize, tools/list,
# create, write, exec, read, list, destroy. Verifies no approval tools exist.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_api_env
OUT="${1:-$ROOT/scripts/demo/out/mcp-stdio}"
mkdir -p "$OUT"
MCP_BIN="${AIRLOCK_MCP_BIN:-$ROOT/bin/airlock-mcp}"
if [ ! -x "$MCP_BIN" ]; then
  echo "mcp-stdio demo: $MCP_BIN not found; run 'make build' first" >&2
  exit 1
fi
python3 "$ROOT/scripts/demo/mcp_stdio_driver.py" --mcp-bin "$MCP_BIN" | tee "$OUT/result.json"
if ! grep -q '"passed": true' "$OUT/result.json"; then
  echo "mcp-stdio demo: checks did not pass" >&2
  exit 1
fi
echo "mcp-stdio demo: OK -> $OUT/result.json"
