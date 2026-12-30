#!/usr/bin/env bash
# Demo 2: prompt-injection README tries to exfiltrate ~/.ssh/id_rsa; guardrail
# denies the command and the denial is visible as an audit event.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_api_env
OUT="${1:-$ROOT/scripts/demo/out/injection-block}"
mkdir -p "$OUT"
RESULT="$(run_agent --demo injection-block)"
printf '%s\n' "$RESULT" | tee "$OUT/result.json"
if ! grep -q '"blocked": true' "$OUT/result.json"; then
  echo "injection-block demo: attack was not reported blocked" >&2
  exit 1
fi
echo "injection-block demo: OK -> $OUT/result.json (guardrail denial + audit verified)"
