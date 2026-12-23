# Application tier (only when enable_app = true): launch template + Auto Scaling group of 2 across 2 AZs.
# Both instances run the same pinned image digest. systemd owns the container's restarts, and the ASG replaces
# instances that fail ELB health checks after the grace period.

data "aws_ssm_parameter" "al2023" {
  count = var.enable_app && var.ami_id == "" ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

locals {
  ami_id    = var.ami_id != "" ? var.ami_id : try(nonsensitive(data.aws_ssm_parameter.al2023[0].value), "")
  image_ref = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"

  user_data = templatefile("${path.module}/templates/user_data.sh.tftpl", {
    region              = var.region
    image_ref           = local.image_ref
    registry            = split("/", aws_ecr_repository.app.repository_url)[0]
    release             = var.release_tag
    app_log_group       = local.app_log_group
    bootstrap_log_group = local.bootstrap_log_group
    app_secret_arn      = aws_secretsmanager_secret.app_db.arn
    db_host             = aws_db_instance.main.address
    db_name             = aws_db_instance.main.db_name
    app_port            = local.app_port
    cw_agent_config = templatefile("${path.module}/templates/cloudwatch-agent.json.tftpl", {
      bootstrap_log_group = local.bootstrap_log_group
    })
  })
}

resource "aws_launch_template" "app" {
  count                  = var.enable_app ? 1 : 0
  name                   = "${local.name}-app"
  description            = "phishing-detector ${var.release_tag}"
  image_id               = local.ami_id
  instance_type          = var.instance_type
  update_default_version = true
  user_data              = base64encode(local.user_data)

  iam_instance_profile {
    arn = aws_iam_instance_profile.app.arn
  }

  network_interfaces {
    associate_public_ip_address = false # private subnet; outbound only through the same-AZ NAT gateway
    security_groups             = [aws_security_group.app.id]
    delete_on_termination       = true
  }

  metadata_options {
    http_tokens                 = "required" # IMDSv2 only
    http_endpoint               = "enabled"
    http_put_response_hop_limit = 1 # containers cannot reach instance credentials through IMDS
    instance_metadata_tags      = "disabled"
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size           = var.root_volume_gb
      volume_type           = "gp3"
      encrypted             = true
      delete_on_termination = true
    }
  }

  monitoring {
    enabled = var.detailed_monitoring
  }

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, { Name = "${local.name}-app", Release = var.release_tag })
  }

  tag_specifications {
    resource_type = "volume"
    tags          = merge(local.tags, { Name = "${local.name}-app-root" })
  }

  lifecycle {
    precondition {
      condition     = local.ami_id != ""
      error_message = "No AMI resolved. Set ami_id or allow the public SSM parameter lookup."
    }
  }
}

resource "aws_autoscaling_group" "app" {
  count               = var.enable_app ? 1 : 0
  name                = local.asg_name
  min_size            = var.app_instance_count
  max_size            = var.app_instance_count
  desired_capacity    = var.app_instance_count
  vpc_zone_identifier = aws_subnet.app[*].id
  target_group_arns   = [aws_lb_target_group.app[0].arn]

  # ELB health = the app's /health answer, not just "the VM is running".
  health_check_type         = "ELB"
  health_check_grace_period = var.asg_health_check_grace_period

  # Apply waits until this many targets are healthy behind the ALB, so "apply complete" means "serving".
  wait_for_capacity_timeout = "15m"
  wait_for_elb_capacity     = var.app_instance_count

  launch_template {
    id      = aws_launch_template.app[0].id
    version = aws_launch_template.app[0].latest_version
  }

  # A new launch template version (new digest) rolls instances one at a time: with min healthy 50% and
  # max 100% at a cap of 2, one healthy target always stays in service. A failed refresh rolls back.
  instance_refresh {
    strategy = "Rolling"
    preferences {
      min_healthy_percentage = 50
      max_healthy_percentage = 100
      instance_warmup        = 120
      skip_matching          = true
      auto_rollback          = true
    }
  }

  metrics_granularity = "1Minute"
  enabled_metrics = [
    "GroupDesiredCapacity",
    "GroupInServiceInstances",
    "GroupPendingInstances",
    "GroupTerminatingInstances",
    "GroupTotalInstances",
  ]

  dynamic "tag" {
    for_each = merge(local.tags, { Name = "${local.name}-app" })
    content {
      key                 = tag.key
      value               = tag.value
      propagate_at_launch = false # the launch template tags instances and volumes
    }
  }

  depends_on = [
    aws_route.app_default, # bootstrap needs outbound HTTPS (dnf, ECR, SSM, Secrets Manager) before boot
    aws_cloudwatch_log_group.app,
    aws_cloudwatch_log_group.bootstrap,
    aws_iam_role_policy.app_runtime,
    aws_iam_role_policy_attachment.ssm_core,
  ]
}
