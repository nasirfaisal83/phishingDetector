#!/usr/bin/env bash
# Rehearsal 3 (database failover). DISRUPTIVE: forces a Multi-AZ RDS failover to the standby in the other AZ,
# then measures how long new scans stay unsaved and when /ready recovers. Requires --yes-i-am-authorized and
# typed confirmation. Never touches the EC2 instances or the Auto Scaling group.
#   scripts/drill_db_failover.sh --yes-i-am-authorized
set -euo pipefail
source "$(dirname "$0")/lib.sh"

[ "${1:-}" = "--yes-i-am-authorized" ] || die "this drill forces an RDS failover; rerun with --yes-i-am-authorized once the owner approves"
load_deploy_env
check_account
need curl
need python3

DB="$(require_out db_identifier)"
BASE="$(require_out alb_url)"
BASE="${BASE%/}"
SAMPLE="$ROOT/samples/neutral.txt"
OUT="$ROOT/evidence/raw/db-failover-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"

db_state() { # prints: status multi_az primary_az secondary_az
  aws rds describe-db-instances --db-instance-identifier "$DB" \
    --query 'DBInstances[0].[DBInstanceStatus,MultiAZ,AvailabilityZone,SecondaryAvailabilityZone]' --output text
}

info "pre-checks"
read -r STATUS MULTI AZ_BEFORE AZ_STANDBY <<<"$(db_state)"
echo "  status=$STATUS multi_az=$MULTI primary=$AZ_BEFORE standby=$AZ_STANDBY" | tee "$OUT/db-before.txt"
[ "$STATUS" = "available" ] || die "database is '$STATUS'; wait until it is available"
[ "$MULTI" = "True" ] || die "database is not Multi-AZ; a forced failover needs a standby (set db_multi_az = true)"
READY="$(curl -sS -o /dev/null --max-time 5 -w '%{http_code}' "$BASE/ready" || echo 000)"
[ "$READY" = "200" ] || die "/ready is $READY before the drill; fix history first"
confirm "Force RDS failover of $DB from $AZ_BEFORE to $AZ_STANDBY? Scans keep working but are not saved for 1-2 minutes."

info "starting probe loop (1 scan/s + /ready through the ALB) -> $OUT/probe.csv"
echo "utc,epoch,scan_status,history_saved,node,ready_status" >"$OUT/probe.csv"
(
  hdr="$(mktemp)"
  while :; do
    body="$(curl -sS --max-time 8 -D "$hdr" -o - -w '\n%{http_code}' -F "file=@$SAMPLE" "$BASE/api/scans" 2>/dev/null || printf '\n000')"
    code="$(printf '%s' "$body" | tail -n 1)"
    saved="$(printf '%s' "$body" | sed '$d' | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("history_saved"))
except Exception: print("n/a")')"
    node="$(grep -i '^x-demo-node:' "$hdr" 2>/dev/null | tr -d '\r' | awk '{print $2}')"
    ready="$(curl -sS -o /dev/null --max-time 5 -w '%{http_code}' "$BASE/ready" 2>/dev/null || echo 000)"
    echo "$(date -u +%H:%M:%S),$(date +%s),$code,$saved,$node,$ready" >>"$OUT/probe.csv"
    sleep 1
  done
) &
PROBE=$!
trap 'kill $PROBE 2>/dev/null || true' EXIT
sleep 5 # baseline: a few saved scans before the failover

T0=$(date +%s)
START_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
info "$(date -u +%T) forcing failover"
aws rds reboot-db-instance --db-instance-identifier "$DB" --force-failover \
  --query 'DBInstance.DBInstanceStatus' --output text

AZ_AFTER=""
while :; do
  sleep 10
  elapsed=$(( $(date +%s) - T0 ))
  read -r STATUS _ AZ_NOW _ <<<"$(db_state)"
  last_ready="$(tail -n 1 "$OUT/probe.csv" | cut -d, -f6)"
  printf '  t+%4ss status=%s primary=%s /ready=%s\n' "$elapsed" "$STATUS" "$AZ_NOW" "$last_ready"
  if [ "$STATUS" = "available" ] && [ "$AZ_NOW" != "$AZ_BEFORE" ] && [ "$last_ready" = "200" ]; then
    AZ_AFTER="$AZ_NOW"
    break
  fi
  [ "$elapsed" -lt 900 ] || { echo "timeout after 15 min"; break; }
done
T1=$(date +%s)
sleep 10 # a few post-recovery probes
kill $PROBE 2>/dev/null || true

db_state >"$OUT/db-after.txt"
aws rds describe-events --source-identifier "$DB" --source-type db-instance --start-time "$START_ISO" \
  --query 'Events[].[Date,Message]' --output text >"$OUT/rds-events.txt" || true

# History outage window: first unsaved scan after T0 until the first saved scan after it.
window="$(awk -F, -v t0="$T0" 'NR>1 && $2>=t0 {
    if (first=="" && $4!="True") first=$2
    if (first!="" && $4=="True") { print $2-first; done=1; exit }
  } END { if (first=="") print "none observed"; else if (!done) print "not recovered during the probe" }' "$OUT/probe.csv")"
total=$(awk 'END{print NR-1}' "$OUT/probe.csv")
unsaved=$(awk -F, 'NR>1 && $4!="True"' "$OUT/probe.csv" | wc -l | tr -d ' ')
non200=$(awk -F, 'NR>1 && $3!="200"' "$OUT/probe.csv" | wc -l | tr -d ' ')

cat <<EOF | tee "$OUT/summary.txt"
DB failover drill summary (UTC $(date -u +%FT%TZ))
  primary AZ before -> after:  $AZ_BEFORE -> ${AZ_AFTER:-unchanged/unknown}
  failover to /ready 200:      $((T1 - T0)) s (polled every 10 s)
  unsaved-scan window:         $window s
  probe scans:                 $total, unsaved: $unsaved, non-200: $non200
  RDS events:
$(sed 's/^/    /' "$OUT/rds-events.txt")
EOF
echo "Raw files (keep private, sanitize before sharing): $OUT"
