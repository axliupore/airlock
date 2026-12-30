#!/usr/bin/env bash
# Demo 5: public Go SDK tour - create sandbox, write files, exec Python, read
# result, list files, renew the sandbox token, exec again, destroy.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_api_env
OUT="${1:-$ROOT/scripts/demo/out/sdk-tour}"
rm -rf "$OUT"
mkdir -p "$OUT"
RESULT="$(cd "$ROOT" && go run ./examples/sdk-tour --out "$OUT")"
printf '%s\n' "$RESULT"
if ! grep -q '"passed": true' "$OUT/result.json"; then
  echo "sdk-tour demo: checks did not pass" >&2
  exit 1
fi
echo "sdk-tour demo: OK -> $OUT/result.json"
