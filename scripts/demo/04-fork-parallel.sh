#!/usr/bin/env bash
# Demo 4: snapshot a base sandbox, fork 5 sandboxes sharing the read-only
# snapshot lower, run different parameters in parallel, verify independent
# outputs, then clean up forks and snapshot (blob + worker layer cache GC).
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_api_env
OUT="${1:-$ROOT/scripts/demo/out/fork-parallel}"
mkdir -p "$OUT"
RESULT="$(run_agent --demo fork-parallel --count 5 --out "$OUT")"
printf '%s\n' "$RESULT" | tee "$OUT/result.json"
if ! grep -q '"fork_count": 5' "$OUT/result.json"; then
  echo "fork-parallel demo: expected fork_count 5" >&2
  exit 1
fi
test -s "$OUT/fork-parallel.json"
echo "fork-parallel demo: OK -> $OUT/result.json and $OUT/fork-parallel.json"
