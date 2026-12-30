#!/usr/bin/env bash
# Demo 6: per-exec resource enforcement - memory OOM, exec timeout cleanup,
# pids limit, and the sandbox session remaining usable afterwards.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_api_env
OUT="${1:-$ROOT/scripts/demo/out/resource-limits}"
rm -rf "$OUT"
mkdir -p "$OUT"
RESULT="$(cd "$ROOT" && go run ./examples/limits-demo --out "$OUT")"
printf '%s\n' "$RESULT"
if ! grep -q '"passed": true' "$OUT/result.json"; then
  echo "resource-limits demo: checks did not pass" >&2
  exit 1
fi
echo "resource-limits demo: OK -> $OUT/result.json"
