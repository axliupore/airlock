#!/usr/bin/env bash
# Demo 3: require_approval -> airlock CLI approves with --note -> retry succeeds.
# By default the same API key is used (self-approval allowed by default policy);
# set AIRLOCK_APPROVER_API_KEY to a separate approval:write key for four-eye.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_api_env
OUT="${1:-$ROOT/scripts/demo/out/approval-flow}"
mkdir -p "$OUT"
CLI_BIN="${AIRLOCK_CLI_BIN:-$ROOT/bin/airlock}"
if [ -x "$CLI_BIN" ]; then
  CLI_CMD="$CLI_BIN"
else
  CLI_CMD="go run ./cmd/airlock"
fi
APPROVER_KEY="${AIRLOCK_APPROVER_API_KEY:-$AIRLOCK_API_KEY}"
APPROVE_CMD="env AIRLOCK_API_KEY=\"$APPROVER_KEY\" $CLI_CMD approvals approve \"\$AIRLOCK_APPROVAL_ID\" --note 'approved by demo CLI'"
RESULT="$(AIRLOCK_APPROVE_CMD="$APPROVE_CMD" run_agent --demo approval-flow)"
printf '%s\n' "$RESULT" | tee "$OUT/result.json"
if ! grep -q '"retry_exit_code": 0' "$OUT/result.json"; then
  echo "approval-flow demo: retry after approval did not succeed" >&2
  exit 1
fi
echo "approval-flow demo: OK -> $OUT/result.json"
