#!/usr/bin/env bash
# Rehearsal 2 (lose one instance). DESTRUCTIVE: terminates ONE Auto Scaling member without lowering desired
# capacity, then measures how the service behaves while the ASG replaces it. Requires --yes-i-am-authorized
# and typed confirmation. Never touches the other node.
#   scripts/drill_instance.sh --yes-i-am-authorized [instance-id] [scan-id-to-reread]
set -euo pipefail
source "$(dirname "$0")/lib.sh"

[ "${1:-}" = "--yes-i-am-authorized" ] || die "this drill terminates an instance; rerun with --yes-i-am-authorized once the owner approves"
shift
load_deploy_env
check_account

ASG="$(require_out asg_name)"
TG="$(require_out target_group_arn)"
BASE="$(require_out alb_url)"
VICTIM="${1:-}"
REREAD="${2:-}"
OUT="$ROOT/evidence/raw/drill-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"

healthy_count() {
  aws elbv2 describe-target-health --target-group-arn "$TG" \
    --query 'length(TargetHealthDescriptions[?TargetHealth.State==`healthy`])' --output text
}

info "pre-checks"
aws elbv2 describe-target-health --target-group-arn "$TG" \
  --query 'TargetHealthDescriptions[].[Target.Id,TargetHealth.State]' --output text | tee "$OUT/targets-before.txt"
[ "$(healthy_count)" -ge 2 ] || die "need 2 healthy targets before the drill"
aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" \
  --query 'AutoScalingGroups[0].Instances[].[InstanceId,AvailabilityZone,LifecycleState,HealthStatus]' --output text \
  | tee "$OUT/asg-before.txt"
if [ -z "$VICTIM" ]; then
  VICTIM="$(awk 'NR==1{print $1}' "$OUT/asg-before.txt")"
fi
grep -q "^$VICTIM" "$OUT/asg-before.txt" || die "$VICTIM is not a member of $ASG"
confirm "Terminate ONLY $VICTIM (desired capacity stays 2)?"

info "starting probe loop (1 request/s through the ALB) -> $OUT/probe.csv"
echo "utc,status,node,seconds" >"$OUT/probe.csv"
( while :; do
    line="$(curl -sS -o /dev/null --max-time 5 -w '%{http_code},%header{x-demo-node},%{time_total}' "$BASE/health" 2>/dev/null || echo "000,,")"
    echo "$(date -u +%H:%M:%S),$line" >>"$OUT/probe.csv"
    sleep 1
  done ) &
PROBE=$!
trap 'kill $PROBE 2>/dev/null || true' EXIT

T0=$(date +%s)
info "$(date -u +%T) terminating $VICTIM"
aws autoscaling terminate-instance-in-auto-scaling-group --instance-id "$VICTIM" \
  --no-should-decrement-desired-capacity --query 'Activity.Description' --output text

replacement=""
while :; do
  sleep 10
  elapsed=$(( $(date +%s) - T0 ))
  members="$(aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" \
    --query 'AutoScalingGroups[0].Instances[].[InstanceId,AvailabilityZone,LifecycleState]' --output text)"
  # Any member that was not in the group before the drill is the replacement.
  replacement="$(echo "$members" | awk '{print $1}' | grep -vxF -f <(awk '{print $1}' "$OUT/asg-before.txt") | head -n 1 || true)"
  healthy="$(healthy_count)"
  printf '  t+%4ss healthy=%s replacement=%s\n' "$elapsed" "$healthy" "${replacement:-none-yet}"
  if [ -n "$replacement" ] && [ "$healthy" -ge 2 ]; then break; fi
  [ "$elapsed" -lt 900 ] || { echo "timeout after 15 min"; break; }
done
T1=$(date +%s)
kill $PROBE 2>/dev/null || true

failed=$(awk -F, 'NR>1 && $2!="200"' "$OUT/probe.csv" | wc -l | tr -d ' ')
total=$(awk 'END{print NR-1}' "$OUT/probe.csv")
aws autoscaling describe-scaling-activities --auto-scaling-group-name "$ASG" --max-items 3 \
  --query 'Activities[].[StartTime,StatusCode,Description]' --output text >"$OUT/activities.txt"
aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" \
  --query 'AutoScalingGroups[0].Instances[].[InstanceId,AvailabilityZone,LifecycleState,HealthStatus]' --output text \
  >"$OUT/asg-after.txt"

cat <<EOF | tee "$OUT/summary.txt"
Drill summary (UTC $(date -u +%FT%TZ))
  terminated:            $VICTIM
  replacement:           ${replacement:-unknown}
  zones after:           $(awk '{print $2}' "$OUT/asg-after.txt" | sort | uniq -c | tr '\n' ' ')
  back to 2 healthy in:  $((T1 - T0)) s
  probe requests:        $total, non-200: $failed
EOF
if [ -n "$REREAD" ]; then
  echo "  re-read earlier scan:  HTTP $(curl -sS -o /dev/null -w '%{http_code}' "$BASE/api/scans/$REREAD")"
fi
echo "Raw files (keep private, sanitize before sharing): $OUT"
