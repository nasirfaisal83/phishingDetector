#!/usr/bin/env bash
# End-to-end smoke test against a running deployment (local Compose or the AWS ALB).
#   scripts/smoke.sh http://localhost:8000
#   scripts/smoke.sh "$(terraform -chdir=infra output -raw alb_url)"
# Uploads only the synthetic samples. Prints request IDs so failures can be traced in logs.
set -euo pipefail

BASE="${1:-http://localhost:8000}"
BASE="${BASE%/}"
SAMPLES="$(cd "$(dirname "$0")/../samples" && pwd)"
PY="$(command -v python3)"
fail=0

check() { # name expected actual
  if [ "$2" = "$3" ]; then printf '  ok    %-34s %s\n' "$1" "$3"; else printf '  FAIL  %-34s expected %s, got %s\n' "$1" "$2" "$3"; fail=1; fi
}
json() { "$PY" -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

echo "Smoke test against $BASE"
check "GET /health" 200 "$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/health")"
check "GET /ready" 200 "$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/ready")"
check "GET / (UI)" 200 "$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/")"

last_id=""
for pair in neutral.txt:0 medium.txt:25 high-risk.txt:70; do
  name="${pair%%:*}"; want="${pair##*:}"
  body="$(curl -sS -D /tmp/smoke-headers.$$ -F "file=@$SAMPLES/$name" "$BASE/api/scans")"
  rid="$(grep -i '^x-request-id:' /tmp/smoke-headers.$$ | tr -d '\r' | awk '{print $2}')"
  node="$(grep -i '^x-demo-node:' /tmp/smoke-headers.$$ | tr -d '\r' | awk '{print $2}')"
  got="$(printf '%s' "$body" | json 'd.get("score")')"
  saved="$(printf '%s' "$body" | json 'd.get("history_saved")')"
  check "POST $name score" "$want" "$got"
  check "POST $name history_saved" "True" "$saved"
  echo "        request_id=$rid node=${node:-?}"
  last_id="$(printf '%s' "$body" | json 'd.get("scan_id")')"
done
rm -f /tmp/smoke-headers.$$

check "GET /api/scans/{id}" 200 "$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/api/scans/$last_id")"
check "saved scan appears in list" True \
  "$(curl -sS "$BASE/api/scans?limit=20" | json "any(i['scan_id']=='$last_id' for i in d['items'])")"
check "unsupported upload -> 415" 415 \
  "$(curl -sS -o /dev/null -w '%{http_code}' -F "file=@$SAMPLES/expected.json" "$BASE/api/scans")"
check "bad limit -> 422" 422 "$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/api/scans?limit=0")"

if [ "$fail" -ne 0 ]; then echo "SMOKE TEST FAILED"; exit 1; fi
echo "SMOKE TEST PASSED"
