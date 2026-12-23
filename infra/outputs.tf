# Non-secret identifiers for the operator command sheet (docs/demo.md). No passwords or secret values.

output "region" {
  value = var.region
}

output "name_prefix" {
  value = local.name
}

output "vpc_id" {
  value = aws_vpc.main.id
}

output "availability_zones" {
  value = local.azs
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "db_identifier" {
  value = aws_db_instance.main.identifier
}

output "db_endpoint" {
  description = "Private RDS DNS name (resolvable only inside the VPC; reach it through the SSM tunnel)."
  value       = aws_db_instance.main.address
}

output "db_master_secret_arn" {
  description = "ARN of the RDS-managed admin secret (operator use only; the app role cannot read it)."
  value       = try(aws_db_instance.main.master_user_secret[0].secret_arn, null)
}

output "app_secret_arn" {
  description = "ARN of the runtime database password secret (value set by scripts/db_init.py)."
  value       = aws_secretsmanager_secret.app_db.arn
}

output "app_enabled" {
  value = var.enable_app
}

output "alb_url" {
  value = var.enable_app ? "${local.https_enabled ? "https" : "http"}://${aws_lb.app[0].dns_name}" : null
}

output "target_group_arn" {
  value = var.enable_app ? aws_lb_target_group.app[0].arn : null
}

output "asg_name" {
  value = var.enable_app ? aws_autoscaling_group.app[0].name : null
}

output "launch_template_version" {
  value = var.enable_app ? aws_launch_template.app[0].latest_version : null
}

output "image_ref" {
  value = var.enable_app ? local.image_ref : null
}

output "log_group" {
  value = var.enable_app ? aws_cloudwatch_log_group.app[0].name : null
}

output "bootstrap_log_group" {
  value = var.enable_app ? aws_cloudwatch_log_group.bootstrap[0].name : null
}

output "dashboard_name" {
  value = var.enable_app ? aws_cloudwatch_dashboard.main[0].dashboard_name : null
}

output "dashboard_url" {
  value = var.enable_app ? "https://${var.region}.console.aws.amazon.com/cloudwatch/home?region=${var.region}#dashboards/dashboard/${local.dashboard_name}" : null
}
