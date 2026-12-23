#!/usr/bin/env bash
# Read-only diagnostics on one or all app nodes via SSM Run Command (no SSH): service state, container,
# local /health and /ready, running image digest and the last bootstrap lines.
#   scripts/node_check.sh [instance-id]
set -euo pipefail
source "$(dirname "$0")/lib.sh"
load_deploy_env
check_account

ASG="$(require_out asg_name)"
if [ -n "${1:-}" ]; then
  IDS="$1"
else
  IDS="$(aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" \
    --query 'AutoScalingGroups[0].Instances[].InstanceId' --output text)"
fi

read -r -d '' DIAG <<'SCRIPT' || true
echo "service: $(systemctl is-active phishing-app)  restarts: $(systemctl show phishing-app -p NRestarts --value)"
docker ps --filter name=phishing-app --format 'container: {{.Status}} image={{.Image}}'
echo "health: $(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:8000/health)"
echo "ready:  $(curl -s --max-time 5 http://127.0.0.1:8000/ready)"
echo "node:   $(grep -o 'NODE_ID=.*' /etc/phishing/app.env)  $(grep -o 'RELEASE=.*' /etc/phishing/app.env)"
echo "--- bootstrap (last 8)"; tail -n 8 /var/log/phishing-bootstrap.log
SCRIPT

for id in $IDS; do
  info "$id"
  params="$(python3 -c 'import json,sys; print(json.dumps({"commands": sys.stdin.read().splitlines()}))' <<<"$DIAG")"
  cmd_id="$(aws ssm send-command --instance-ids "$id" --document-name AWS-RunShellScript \
    --comment "phishing-detector read-only diagnostics" --parameters "$params" \
    --query 'Command.CommandId' --output text)"
  aws ssm wait command-executed --command-id "$cmd_id" --instance-id "$id" 2>/dev/null || true
  aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$id" \
    --query 'StandardOutputContent' --output text
done
