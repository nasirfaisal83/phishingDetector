#!/usr/bin/env bash
# Open a temporary SSM port-forwarding session: 127.0.0.1:$TUNNEL_LOCAL_PORT -> app node -> RDS:5432.
# The database stays private (no public endpoint, no SSH, no bastion). Close with Ctrl-C when done.
#   scripts/tunnel.sh [instance-id]
set -euo pipefail
source "$(dirname "$0")/lib.sh"
load_deploy_env
need session-manager-plugin
check_account

DB_HOST="$(require_out db_endpoint)"
ASG="$(require_out asg_name)"
TARGET="${1:-}"
if [ -z "$TARGET" ]; then
  TARGET="$(aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" \
    --query 'AutoScalingGroups[0].Instances[?LifecycleState==`InService`].InstanceId | [0]' --output text)"
fi
[[ "$TARGET" =~ ^i-[0-9a-f]+$ ]] || die "no InService instance found in $ASG"
PING="$(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$TARGET" \
  --query 'InstanceInformationList[0].PingStatus' --output text)"
[ "$PING" = "Online" ] || die "instance $TARGET is not registered with Systems Manager yet (PingStatus=$PING)"

info "forwarding 127.0.0.1:$TUNNEL_LOCAL_PORT -> $TARGET -> RDS:5432 (Ctrl-C to close)"
exec aws ssm start-session --target "$TARGET" \
  --document-name AWS-StartPortForwardingSessionToRemoteHost \
  --parameters "host=$DB_HOST,portNumber=5432,localPortNumber=$TUNNEL_LOCAL_PORT"
