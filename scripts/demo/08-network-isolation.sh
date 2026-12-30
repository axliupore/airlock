#!/usr/bin/env bash
# Demo 8: default network mode "none" - no default route, no proxy env,
# public IP unreachable, loopback still works.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_api_env
OUT="${1:-$ROOT/scripts/demo/out/network-isolation}"
rm -rf "$OUT"
mkdir -p "$OUT"
RESULT="$(cd "$ROOT" && go run ./examples/net-demo --out "$OUT")"
printf '%s\n' "$RESULT"
if ! grep -q '"passed": true' "$OUT/result.json"; then
  echo "network-isolation demo: checks did not pass" >&2
  exit 1
fi
echo "network-isolation demo: OK -> $OUT/result.json"
