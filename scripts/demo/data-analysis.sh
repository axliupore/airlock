#!/usr/bin/env bash
# Demo 1: upload CSV -> write Python analysis script -> run -> download PNG.
# Uses the LLM tool loop when AIRLOCK_LLM_* / OPENAI_* is configured, otherwise
# runs a deterministic offline scripted path against the same sandbox APIs.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_api_env
OUT="${1:-$ROOT/scripts/demo/out/data-analysis}"
rm -rf "$OUT"
mkdir -p "$OUT"
RESULT="$(run_agent --demo data-analysis --out "$OUT" --data "$ROOT/scripts/demo/data/sales.csv")"
printf '%s\n' "$RESULT"
test -s "$OUT/chart.png"
MAGIC="$(od -An -tx1 -N8 "$OUT/chart.png" | tr -d ' \n')"
if [ "$MAGIC" != "89504e470d0a1a0a" ]; then
  echo "data-analysis demo: chart.png is not a valid PNG (magic=$MAGIC)" >&2
  exit 1
fi
test -s "$OUT/summary.txt"
echo "data-analysis demo: OK -> $OUT/chart.png ($(wc -c < "$OUT/chart.png" | tr -d ' ') bytes) and $OUT/summary.txt"
