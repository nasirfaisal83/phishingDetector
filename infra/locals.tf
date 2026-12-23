data "aws_availability_zones" "available" {
  state = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

data "aws_caller_identity" "current" {}

locals {
  name = "phish-${var.environment}-${var.demo_suffix}"

  tags = {
    Project     = "phishing-detector"
    Environment = var.environment
    DemoSuffix  = var.demo_suffix
    Owner       = var.owner_alias
    ManagedBy   = "terraform"
  }

  azs = length(var.availability_zones) == 2 ? var.availability_zones : slice(data.aws_availability_zones.available.names, 0, 2)

  https_enabled = var.certificate_arn != ""
  app_port      = 8000

  app_log_group       = "/phishing/${local.name}/app"
  bootstrap_log_group = "/phishing/${local.name}/bootstrap"
  metric_namespace    = "PhishingDetector/${local.name}"

  # Names used by the app tier and monitoring. They are known before the resources exist.
  asg_name       = "${local.name}-app"
  dashboard_name = "${local.name}-overview"
}
