# Monitoring as code: log groups, a log-based metric, alarms, optional SNS email, saved Logs Insights
# queries and one dashboard organized around the assignment's monitoring questions.

resource "aws_cloudwatch_log_group" "app" {
  count             = var.enable_app ? 1 : 0
  name              = local.app_log_group
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_group" "bootstrap" {
  count             = var.enable_app ? 1 : 0
  name              = local.bootstrap_log_group
  retention_in_days = var.log_retention_days
}

# A scan that returned 200 but was not saved is invisible to ALB status codes. This metric makes it visible.
resource "aws_cloudwatch_log_metric_filter" "history_write_failed" {
  count          = var.enable_app ? 1 : 0
  name           = "${local.name}-history-write-failed"
  log_group_name = aws_cloudwatch_log_group.app[0].name
  pattern        = "{ $.event = \"history_write_failed\" }"
  metric_transformation {
    name          = "HistoryWriteFailed"
    namespace     = local.metric_namespace
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

resource "aws_cloudwatch_log_metric_filter" "app_5xx" {
  count          = var.enable_app ? 1 : 0
  name           = "${local.name}-app-5xx"
  log_group_name = aws_cloudwatch_log_group.app[0].name
  pattern        = "{ $.event = \"request_completed\" && $.status >= 500 }"
  metric_transformation {
    name          = "AppResponses5xx"
    namespace     = local.metric_namespace
    value         = "1"
    default_value = "0"
    unit          = "Count"
  }
}

# ---------------------------------------------------------------- alarms

resource "aws_sns_topic" "alarms" {
  count = var.enable_app && var.alarm_email != "" ? 1 : 0
  name  = "${local.name}-alarms"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.enable_app && var.alarm_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.alarms[0].arn
  protocol  = "email"
  endpoint  = var.alarm_email # the recipient must click the confirmation link before anything is delivered
}

locals {
  alarm_actions = var.enable_app && var.alarm_email != "" ? [aws_sns_topic.alarms[0].arn] : []
  lb_dim        = var.enable_app ? aws_lb.app[0].arn_suffix : ""
  tg_dim        = var.enable_app ? aws_lb_target_group.app[0].arn_suffix : ""
}

resource "aws_cloudwatch_metric_alarm" "healthy_hosts_low" {
  count               = var.enable_app ? 1 : 0
  alarm_name          = "${local.name}-healthy-targets-below-${var.app_instance_count}"
  alarm_description   = "Fewer than ${var.app_instance_count} healthy targets for 2 consecutive minutes. Missing data = breaching: no metric means no healthy targets are being reported."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HealthyHostCount"
  dimensions          = { LoadBalancer = local.lb_dim, TargetGroup = local.tg_dim }
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 2
  threshold           = var.app_instance_count
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "asg_in_service_low" {
  count               = var.enable_app ? 1 : 0
  alarm_name          = "${local.name}-in-service-below-${var.app_instance_count}"
  alarm_description   = "Auto Scaling group has fewer InService instances than desired for 3 minutes (capacity view, independent of target metrics)."
  namespace           = "AWS/AutoScaling"
  metric_name         = "GroupInServiceInstances"
  dimensions          = { AutoScalingGroupName = local.asg_name }
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 3
  threshold           = var.app_instance_count
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "target_5xx" {
  count               = var.enable_app ? 1 : 0
  alarm_name          = "${local.name}-target-5xx"
  alarm_description   = "Application (target) returned 5xx at least twice in 5 minutes. Missing data = not breaching: no errors are published when there are none."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HTTPCode_Target_5XX_Count"
  dimensions          = { LoadBalancer = local.lb_dim, TargetGroup = local.tg_dim }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 2
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "elb_5xx" {
  count               = var.enable_app ? 1 : 0
  alarm_name          = "${local.name}-alb-5xx"
  alarm_description   = "The load balancer itself generated 5xx (502/503/504: no healthy target, connection or timeout problems) at least twice in 5 minutes."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HTTPCode_ELB_5XX_Count"
  dimensions          = { LoadBalancer = local.lb_dim }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 2
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "history_write_failed" {
  count               = var.enable_app ? 1 : 0
  alarm_name          = "${local.name}-history-write-failed"
  alarm_description   = "At least one scan completed but could not be saved to RDS in 5 minutes. Users saw a warning; check /ready, RDS and logs."
  namespace           = local.metric_namespace
  metric_name         = "HistoryWriteFailed"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

resource "aws_cloudwatch_metric_alarm" "db_storage_low" {
  count               = var.enable_app ? 1 : 0
  alarm_name          = "${local.name}-rds-free-storage-low"
  alarm_description   = "RDS free storage below 2 GiB."
  namespace           = "AWS/RDS"
  metric_name         = "FreeStorageSpace"
  dimensions          = { DBInstanceIdentifier = aws_db_instance.main.identifier }
  statistic           = "Minimum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 2 * 1024 * 1024 * 1024
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "missing"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

# ---------------------------------------------------------------- saved Logs Insights queries

resource "aws_cloudwatch_query_definition" "find_request" {
  count           = var.enable_app ? 1 : 0
  name            = "${local.name}/1-find-one-request"
  log_group_names = [aws_cloudwatch_log_group.app[0].name]
  query_string    = <<-EOT
    fields @timestamp, node_id, event, route, status, duration_ms, db_ms, history_saved, error_code, @logStream
    | filter request_id = "REPLACE_WITH_REQUEST_ID"
    | sort @timestamp asc
  EOT
}

resource "aws_cloudwatch_query_definition" "traffic_by_node" {
  count           = var.enable_app ? 1 : 0
  name            = "${local.name}/2-scan-traffic-and-p95-by-node"
  log_group_names = [aws_cloudwatch_log_group.app[0].name]
  query_string    = <<-EOT
    filter event = "request_completed" and route = "/api/scans" and method = "POST"
    | stats count(*) as scans, pct(duration_ms, 95) as p95_ms by node_id, bin(5m)
  EOT
}

resource "aws_cloudwatch_query_definition" "failures" {
  count           = var.enable_app ? 1 : 0
  name            = "${local.name}/3-failures-and-degraded-results"
  log_group_names = [aws_cloudwatch_log_group.app[0].name]
  query_string    = <<-EOT
    fields @timestamp, node_id, request_id, event, route, status, error_code
    | filter status >= 500 or event = "history_write_failed" or event = "history_read_failed" or event = "reputation_unavailable" or event = "unhandled_error"
    | sort @timestamp desc
    | limit 50
  EOT
}

resource "aws_cloudwatch_query_definition" "bootstrap" {
  count           = var.enable_app ? 1 : 0
  name            = "${local.name}/4-bootstrap-and-node-identity"
  log_group_names = [aws_cloudwatch_log_group.bootstrap[0].name]
  query_string    = <<-EOT
    fields @timestamp, @logStream, event, step, status, node_id, instance_id, az, release
    | sort @timestamp desc
    | limit 100
  EOT
}

# ---------------------------------------------------------------- dashboard

locals {
  dashboard_alarm_arns = var.enable_app ? [
    aws_cloudwatch_metric_alarm.healthy_hosts_low[0].arn,
    aws_cloudwatch_metric_alarm.asg_in_service_low[0].arn,
    aws_cloudwatch_metric_alarm.target_5xx[0].arn,
    aws_cloudwatch_metric_alarm.elb_5xx[0].arn,
    aws_cloudwatch_metric_alarm.history_write_failed[0].arn,
    aws_cloudwatch_metric_alarm.db_storage_low[0].arn,
  ] : []
}

resource "aws_cloudwatch_dashboard" "main" {
  count          = var.enable_app ? 1 : 0
  dashboard_name = local.dashboard_name
  dashboard_body = jsonencode(local.dashboard_body) # defined in dashboard.tf
}
