# Offline tests for the Terraform root: `terraform -chdir=infra test`
# A mock AWS provider means no credentials, no API calls and no cost. These tests prove the plan logic
# (switches, validations, security boundaries, rendered bootstrap), not AWS behavior. Live checks are in docs/evidence.md.

mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a", "us-east-1b", "us-east-1c"] }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_ssm_parameter" {
    defaults = { value = "ami-0123456789abcdef0" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  mock_resource "aws_ecr_repository" {
    defaults = {
      arn            = "arn:aws:ecr:us-east-1:123456789012:repository/phish-demo-t1"
      repository_url = "123456789012.dkr.ecr.us-east-1.amazonaws.com/phish-demo-t1"
    }
  }
  mock_resource "aws_db_instance" {
    defaults = {
      address = "phish-demo-t1-db.abc123.us-east-1.rds.amazonaws.com"
      db_name = "phishing"
    }
  }
  mock_resource "aws_lb" {
    defaults = {
      arn        = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/phish-demo-t1-alb/0123456789abcdef"
      arn_suffix = "app/phish-demo-t1-alb/0123456789abcdef"
      dns_name   = "phish-demo-t1-alb-1.us-east-1.elb.amazonaws.com"
    }
  }
  mock_resource "aws_lb_target_group" {
    defaults = {
      arn        = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/phish-demo-t1-tg/0123456789abcdef"
      arn_suffix = "targetgroup/phish-demo-t1-tg/0123456789abcdef"
    }
  }
  mock_resource "aws_iam_instance_profile" {
    defaults = { arn = "arn:aws:iam::123456789012:instance-profile/phish-demo-t1-app-instance" }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = { arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:phish-demo-t1/db/app-runtime-AbCdEf" }
  }
  mock_resource "aws_cloudwatch_metric_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:123456789012:alarm:mock" }
  }
  mock_resource "aws_launch_template" {
    defaults = { id = "lt-0123456789abcdef0", latest_version = 1 }
  }
}

variables {
  expected_account_id = "123456789012"
  demo_suffix         = "t1"
  owner_alias         = "candidate"
  allowed_cidrs       = ["203.0.113.10/32"]
}

run "foundation_only_creates_no_app_tier" {
  command = apply

  assert {
    condition     = length(aws_autoscaling_group.app) == 0 && length(aws_lb.app) == 0 && length(aws_cloudwatch_dashboard.main) == 0
    error_message = "enable_app=false must not create the ALB, ASG or dashboard."
  }
  assert {
    condition     = aws_db_instance.main.publicly_accessible == false && aws_db_instance.main.storage_encrypted
    error_message = "RDS must be private and encrypted."
  }
  assert {
    condition     = aws_db_instance.main.manage_master_user_password == true && aws_db_instance.main.multi_az == true
    error_message = "RDS master password must be managed by RDS; Multi-AZ standby on by default."
  }
  assert {
    condition     = aws_ecr_repository.app.image_tag_mutability == "IMMUTABLE"
    error_message = "ECR tags must be immutable."
  }
  assert {
    condition     = output.alb_url == null
    error_message = "No ALB URL before the app tier exists."
  }
  assert {
    condition     = length(aws_subnet.public) == 2 && aws_subnet.public[0].availability_zone != aws_subnet.public[1].availability_zone
    error_message = "Public subnets must be in two different AZs."
  }
  assert {
    condition     = alltrue([for s in aws_subnet.db : s.map_public_ip_on_launch == false])
    error_message = "Database subnets must not auto-assign public IPs."
  }
  assert {
    condition     = length(aws_nat_gateway.main) == 0 && length(aws_eip.nat) == 0 && length(aws_route.app_default) == 0
    error_message = "NAT gateways (billed hourly) must exist only with the app tier."
  }
  assert {
    condition = (length(aws_subnet.app) == 2 && aws_subnet.app[0].availability_zone != aws_subnet.app[1].availability_zone
    && alltrue([for s in aws_subnet.app : s.map_public_ip_on_launch == false]))
    error_message = "Two private app subnets in different AZs, without public IP mapping."
  }
}

run "single_instance_db_switch_is_honored" {
  command = plan
  variables {
    db_multi_az = false
  }
  assert {
    condition     = aws_db_instance.main.multi_az == false
    error_message = "db_multi_az = false must create a single-instance database."
  }
}

run "app_tier_is_two_nodes_behind_alb" {
  command = apply

  variables {
    enable_app   = true
    image_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    release_tag  = "test-1"
  }

  assert {
    condition     = aws_autoscaling_group.app[0].min_size == 2 && aws_autoscaling_group.app[0].max_size == 2 && aws_autoscaling_group.app[0].desired_capacity == 2
    error_message = "ASG must be min = max = desired = 2."
  }
  assert {
    condition     = aws_autoscaling_group.app[0].health_check_type == "ELB" && length(aws_autoscaling_group.app[0].vpc_zone_identifier) == 2
    error_message = "ASG must use ELB health checks across two subnets."
  }
  assert {
    condition     = aws_launch_template.app[0].metadata_options[0].http_tokens == "required" && aws_launch_template.app[0].metadata_options[0].http_put_response_hop_limit == 1
    error_message = "IMDSv2 must be required with hop limit 1."
  }
  assert {
    condition     = aws_launch_template.app[0].block_device_mappings[0].ebs[0].encrypted == "true"
    error_message = "Root volume must be encrypted."
  }
  assert {
    condition     = aws_lb_target_group.app[0].health_check[0].path == "/health" && aws_lb_target_group.app[0].port == 8000 && aws_lb_target_group.app[0].stickiness[0].enabled == false
    error_message = "Target group: /health on 8000, no stickiness."
  }
  assert {
    condition     = strcontains(base64decode(aws_launch_template.app[0].user_data), "@sha256:1111111111111111111111111111111111111111111111111111111111111111")
    error_message = "User data must pull the pinned digest."
  }
  assert {
    condition     = !strcontains(base64decode(aws_launch_template.app[0].user_data), ":latest") && strcontains(base64decode(aws_launch_template.app[0].user_data), "DB_SSLMODE=verify-full")
    error_message = "User data must not use :latest and must verify the RDS certificate."
  }
  assert {
    condition     = output.alb_url == "http://phish-demo-t1-alb-1.us-east-1.elb.amazonaws.com"
    error_message = "Without a certificate the ALB URL is HTTP."
  }
  assert {
    condition     = length(aws_lb_listener.https) == 0 && aws_lb_listener.http[0].default_action[0].type == "forward"
    error_message = "Without a certificate: one HTTP listener that forwards."
  }
  assert {
    condition     = keys(aws_vpc_security_group_ingress_rule.alb_http) == ["203.0.113.10/32"]
    error_message = "ALB ingress must be exactly the allowed CIDRs."
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.app_from_alb.referenced_security_group_id == aws_security_group.alb.id && aws_vpc_security_group_ingress_rule.app_from_alb.cidr_ipv4 == null
    error_message = "App port must be reachable only from the ALB security group."
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.db_from_app.referenced_security_group_id == aws_security_group.app.id
    error_message = "Database must accept only the app security group."
  }
  assert {
    condition     = length(aws_cloudwatch_metric_alarm.healthy_hosts_low) == 1 && aws_cloudwatch_metric_alarm.healthy_hosts_low[0].treat_missing_data == "breaching"
    error_message = "Healthy-host alarm must exist and treat missing data as breaching."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.target_5xx[0].treat_missing_data == "notBreaching" && aws_cloudwatch_metric_alarm.target_5xx[0].threshold == 2
    error_message = "Sparse 5xx alarms must not fire on missing data."
  }
  assert {
    condition     = aws_cloudwatch_log_group.app[0].retention_in_days == 3
    error_message = "Short log retention."
  }
  assert {
    condition     = length(aws_sns_topic.alarms) == 0
    error_message = "No SNS topic unless an alarm email is configured."
  }
  assert {
    condition     = length(jsondecode(aws_cloudwatch_dashboard.main[0].dashboard_body).widgets) > 15
    error_message = "Dashboard must render."
  }
  assert {
    condition = (length(aws_nat_gateway.main) == 2
      && aws_nat_gateway.main[0].subnet_id == aws_subnet.public[0].id
    && aws_nat_gateway.main[1].subnet_id == aws_subnet.public[1].id)
    error_message = "One NAT gateway per AZ, each in that AZ's public subnet."
  }
  assert {
    condition = alltrue([for i in [0, 1] :
      aws_route.app_default[i].route_table_id == aws_route_table.app[i].id
      && aws_route.app_default[i].nat_gateway_id == aws_nat_gateway.main[i].id
      && aws_route_table_association.app[i].subnet_id == aws_subnet.app[i].id
    && aws_route_table_association.app[i].route_table_id == aws_route_table.app[i].id])
    error_message = "Each app subnet must leave through the NAT gateway in its own AZ."
  }
  assert {
    condition     = toset(aws_autoscaling_group.app[0].vpc_zone_identifier) == toset(aws_subnet.app[*].id)
    error_message = "App instances must run in the private app subnets."
  }
  assert {
    condition     = aws_launch_template.app[0].network_interfaces[0].associate_public_ip_address == "false"
    error_message = "App instances must not get a public IP."
  }
  assert {
    condition     = length([for w in jsondecode(aws_cloudwatch_dashboard.main[0].dashboard_body).widgets : w if strcontains(jsonencode(w), "AWS/NATGateway")]) == 2
    error_message = "Dashboard must show one NAT widget per AZ."
  }
}

run "https_when_certificate_given" {
  command = plan

  variables {
    enable_app      = true
    image_digest    = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
    certificate_arn = "arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"
  }

  assert {
    condition     = length(aws_lb_listener.https) == 1 && aws_lb_listener.http[0].default_action[0].type == "redirect"
    error_message = "With a certificate: HTTPS listener plus HTTP redirect."
  }
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.alb_https) == 1
    error_message = "HTTPS ingress only from allowed CIDRs."
  }
}

run "rejects_open_ingress" {
  command = plan
  variables {
    allowed_cidrs = ["0.0.0.0/0"]
  }
  expect_failures = [var.allowed_cidrs]
}

run "rejects_wide_ingress" {
  command = plan
  variables {
    allowed_cidrs = ["10.0.0.0/8"]
  }
  expect_failures = [var.allowed_cidrs]
}

run "rejects_app_without_digest" {
  command = plan
  variables {
    enable_app   = true
    image_digest = ""
  }
  expect_failures = [var.image_digest]
}

run "rejects_mutable_tag_as_digest" {
  command = plan
  variables {
    enable_app   = true
    image_digest = "latest"
  }
  expect_failures = [var.image_digest]
}

run "rejects_bad_account_id" {
  command = plan
  variables {
    expected_account_id = "1234"
  }
  expect_failures = [var.expected_account_id]
}
