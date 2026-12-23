#!/usr/bin/env bash
# Read-only inventory after `terraform destroy`: looks for anything left from this project by tag and by
# name prefix. Run it again later for asynchronous deletions (RDS, ENIs, secrets).
#   scripts/post_destroy_check.sh <demo_suffix> [environment]
set -uo pipefail
source "$(dirname "$0")/lib.sh"
load_deploy_env
check_account

SUFFIX="${1:?usage: post_destroy_check.sh <demo_suffix> [environment]}"
ENVIRONMENT="${2:-demo}"
PREFIX="phish-$ENVIRONMENT-$SUFFIX"
left=0

report() { # report "<what>" "<output>"
  if [ -n "$2" ] && [ "$2" != "None" ]; then
    echo "  RETAINED  $1:"; echo "$2" | sed 's/^/            /'; left=1
  else
    echo "  clean     $1"
  fi
}

echo "Terraform state:"
report "state entries" "$(terraform -chdir="$ROOT/infra" state list 2>/dev/null)"

echo "Tagged resources (Project=phishing-detector, DemoSuffix=$SUFFIX; the tagging index can lag for a while):"
report "tagged" "$(aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=phishing-detector Key=DemoSuffix,Values="$SUFFIX" --query 'ResourceTagMappingList[].ResourceARN' --output text)"

echo "Direct checks:"
report "EC2 instances (not terminated)" "$(aws ec2 describe-instances --filters Name=tag:DemoSuffix,Values="$SUFFIX" Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down --query 'Reservations[].Instances[].InstanceId' --output text)"
report "EBS volumes" "$(aws ec2 describe-volumes --filters Name=tag:DemoSuffix,Values="$SUFFIX" --query 'Volumes[].VolumeId' --output text)"
report "launch templates" "$(aws ec2 describe-launch-templates --filters Name=tag:DemoSuffix,Values="$SUFFIX" --query 'LaunchTemplates[].LaunchTemplateName' --output text)"
report "Auto Scaling groups" "$(aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$PREFIX-app" --query 'AutoScalingGroups[].AutoScalingGroupName' --output text)"
report "load balancers" "$(aws elbv2 describe-load-balancers --names "$PREFIX-alb" --query 'LoadBalancers[].LoadBalancerArn' --output text 2>/dev/null)"
report "target groups" "$(aws elbv2 describe-target-groups --names "$PREFIX-tg" --query 'TargetGroups[].TargetGroupArn' --output text 2>/dev/null)"
report "RDS instances" "$(aws rds describe-db-instances --db-instance-identifier "$PREFIX-db" --query 'DBInstances[].[DBInstanceIdentifier,DBInstanceStatus]' --output text 2>/dev/null)"
report "RDS snapshots (manual)" "$(aws rds describe-db-snapshots --db-instance-identifier "$PREFIX-db" --query 'DBSnapshots[].DBSnapshotIdentifier' --output text 2>/dev/null)"
report "RDS retained automated backups" "$(aws rds describe-db-instance-automated-backups --db-instance-identifier "$PREFIX-db" --query 'DBInstanceAutomatedBackups[].Status' --output text 2>/dev/null)"
report "ECR repository" "$(aws ecr describe-repositories --repository-names "$PREFIX" --query 'repositories[].repositoryName' --output text 2>/dev/null)"
report "secrets (incl. pending deletion)" "$(aws secretsmanager list-secrets --include-planned-deletion --filters Key=name,Values="$PREFIX/" --query 'SecretList[].[Name,DeletedDate]' --output text)"
report "RDS-managed master secrets" "$(aws secretsmanager list-secrets --include-planned-deletion --filters Key=tag-value,Values="$SUFFIX" --query 'SecretList[].Name' --output text)"
report "log groups" "$(aws logs describe-log-groups --log-group-name-prefix "/phishing/$PREFIX/" --query 'logGroups[].logGroupName' --output text)"
report "alarms" "$(aws cloudwatch describe-alarms --alarm-name-prefix "$PREFIX-" --query 'MetricAlarms[].AlarmName' --output text)"
report "dashboards" "$(aws cloudwatch list-dashboards --dashboard-name-prefix "$PREFIX-" --query 'DashboardEntries[].DashboardName' --output text)"
report "SNS topics" "$(aws sns list-topics --query "Topics[?contains(TopicArn, '$PREFIX-')].TopicArn" --output text)"
report "IAM roles" "$(aws iam list-roles --query "Roles[?starts_with(RoleName, '$PREFIX-')].RoleName" --output text)"
report "instance profiles" "$(aws iam list-instance-profiles --query "InstanceProfiles[?starts_with(InstanceProfileName, '$PREFIX-')].InstanceProfileName" --output text)"
report "VPCs" "$(aws ec2 describe-vpcs --filters Name=tag:DemoSuffix,Values="$SUFFIX" --query 'Vpcs[].VpcId' --output text)"
report "network interfaces" "$(aws ec2 describe-network-interfaces --filters Name=description,Values="*$PREFIX*" --query 'NetworkInterfaces[].NetworkInterfaceId' --output text)"
report "NAT gateways (not deleted)" "$(aws ec2 describe-nat-gateways --filter Name=tag:DemoSuffix,Values="$SUFFIX" Name=state,Values=pending,available,deleting,failed --query 'NatGateways[].[NatGatewayId,State]' --output text)"
report "Elastic IPs (tagged)" "$(aws ec2 describe-addresses --filters Name=tag:DemoSuffix,Values="$SUFFIX" --query 'Addresses[].PublicIp' --output text)"
report "Logs Insights saved queries" "$(aws logs describe-query-definitions --query-definition-name-prefix "$PREFIX/" --query 'queryDefinitions[].name' --output text)"

echo
if [ "$left" -eq 0 ]; then
  echo "RESULT: no project resources found. Recheck billing in 24 h (charges post with a delay)."
else
  echo "RESULT: resources remain. Some deletions are asynchronous; wait 5-10 minutes and run again."
  exit 1
fi
