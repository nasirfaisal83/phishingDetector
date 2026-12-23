#!/usr/bin/env bash
# Rehearsal 1 (shared data): save a scan through the ALB, then read it back over fresh connections until a
# DIFFERENT node serves it. That proves both nodes read the same RDS data. Read-only apart from one scan.
#   scripts/probe_shared.sh [alb_url]
set -euo pipefail
source "$(dirname "$0")/lib.sh"

BASE="${1:-$(tf_out alb_url)}"
[ -n "$BASE" ] || die "pass the ALB URL or apply the app stage first"
BASE="${BASE%/}"
SAMPLE="$ROOT/samples/high-risk.txt"
HDR="$(mktemp)"; trap 'rm -f "$HDR"' EXIT

body="$(curl -sS --max-time 15 -D "$HDR" -F "file=@$SAMPLE" "$BASE/api/scans")"
writer="$(grep -i '^x-demo-node:' "$HDR" | tr -d '\r' | awk '{print $2}')"
scan_id="$(printf '%s' "$body" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["scan_id"]) if d.get("history_saved") else sys.exit("scan was NOT saved: " + str(d.get("warnings")))')"
info "saved scan $scan_id via node $writer"

for attempt in $(seq 1 20); do
  # A new curl process = a new TCP connection, so the ALB picks a target again (no stickiness).
  code="$(curl -sS --max-time 10 -o /dev/null -D "$HDR" -w '%{http_code}' "$BASE/api/scans/$scan_id")"
  reader="$(grep -i '^x-demo-node:' "$HDR" | tr -d '\r' | awk '{print $2}')"
  rid="$(grep -i '^x-request-id:' "$HDR" | tr -d '\r' | awk '{print $2}')"
  printf '  read %2d: HTTP %s from %s (request_id %s)\n' "$attempt" "$code" "$reader" "$rid"
  if [ "$code" = "200" ] && [ -n "$reader" ] && [ "$reader" != "$writer" ]; then
    info "PASS: written by $writer, read back by $reader"
    exit 0
  fi
  sleep 1
done
echo "INCONCLUSIVE: every read landed on $writer. Correlate node_id in logs or check each node with scripts/node_check.sh."
exit 2
