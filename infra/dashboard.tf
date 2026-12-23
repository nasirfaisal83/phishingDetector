# Dashboard body, organized around the assignment's questions. Every graph has a note explaining what it
# measures and why it may be empty. Per-instance graphs use SEARCH, so replacement instances appear
# automatically without changing the dashboard.

locals {
  r = var.region

  # SEARCH expressions (dedicated demo account: EC2-wide searches only see this project's instances).
  search_cpu_agent  = "SEARCH('Namespace=\"CWAgent\" MetricName=\"cpu_usage_active\" AutoScalingGroupName=\"${local.asg_name}\"', 'Average', 60)"
  search_mem        = "SEARCH('Namespace=\"CWAgent\" MetricName=\"mem_used_percent\" AutoScalingGroupName=\"${local.asg_name}\"', 'Average', 60)"
  search_disk       = "SEARCH('Namespace=\"CWAgent\" MetricName=\"disk_used_percent\" AutoScalingGroupName=\"${local.asg_name}\"', 'Maximum', 60)"
  search_status_chk = "SEARCH('{AWS/EC2,InstanceId} MetricName=\"StatusCheckFailed\"', 'Maximum', 300)"

  header_md = join("\n", [
    "# ${local.name}: phishing detector operations",
    "Answers five questions: **1** are the instances and app healthy, **2** how busy are they, **3** how many requests reach the ALB, **4** are requests succeeding, **5** where are the logs. Storage health is at the bottom.",
    "Notes: ALB error metrics are only published when errors occur, so an empty error graph usually means *zero*, not *broken*. Metrics arrive 1-3 minutes late. EC2 basic metrics are 5-minute; agent metrics are 1-minute. Widen the time range if graphs look empty.",
  ])

  dashboard_body = {
    widgets = concat([
      { type = "text", x = 0, y = 0, width = 24, height = 3, properties = { markdown = local.header_md } },

      # ------------------------------------------------------------ 1. health
      { type = "text", x = 0, y = 3, width = 24, height = 1, properties = { markdown = "## 1. Are the EC2 instances and the app healthy? (ALB health = the app answers `/health`; EC2 status checks = the VM/OS only)" } },
      {
        type = "metric", x = 0, y = 4, width = 8, height = 6
        properties = {
          title  = "Healthy / unhealthy targets (expect ${var.app_instance_count} healthy)"
          region = local.r, view = "timeSeries", stat = "Minimum", period = 60
          metrics = [
            ["AWS/ApplicationELB", "HealthyHostCount", "TargetGroup", local.tg_dim, "LoadBalancer", local.lb_dim, { stat = "Minimum", label = "Healthy (min)" }],
            [".", "UnHealthyHostCount", ".", ".", ".", ".", { stat = "Maximum", label = "Unhealthy (max)", color = "#d62728" }],
          ]
          yAxis       = { left = { min = 0 } }
          annotations = { horizontal = [{ value = var.app_instance_count, label = "expected" }] }
        }
      },
      {
        type = "metric", x = 8, y = 4, width = 8, height = 6
        properties = {
          title  = "Auto Scaling capacity (in service vs desired)"
          region = local.r, view = "timeSeries", period = 60
          metrics = [
            ["AWS/AutoScaling", "GroupInServiceInstances", "AutoScalingGroupName", local.asg_name, { stat = "Minimum", label = "InService" }],
            [".", "GroupDesiredCapacity", ".", ".", { stat = "Maximum", label = "Desired" }],
            [".", "GroupPendingInstances", ".", ".", { stat = "Maximum", label = "Pending (booting)" }],
          ]
          yAxis = { left = { min = 0 } }
        }
      },
      {
        type = "metric", x = 16, y = 4, width = 8, height = 6
        properties = {
          title  = "EC2 status check failed (1 = failing; per instance, 5-min)"
          region = local.r, view = "timeSeries", period = 300
          metrics = [
            [{ expression = local.search_status_chk, id = "status", label = "" }],
          ]
          yAxis = { left = { min = 0, max = 1 } }
        }
      },

      # ------------------------------------------------------------ 2. resource use
      { type = "text", x = 0, y = 10, width = 24, height = 1, properties = { markdown = "## 2. How much CPU and memory do they use? (CloudWatch agent, per instance; new instances appear automatically)" } },
      {
        type = "metric", x = 0, y = 11, width = 8, height = 6
        properties = {
          title  = "CPU % per instance (agent) + group avg/max (EC2)"
          region = local.r, view = "timeSeries", period = 60
          metrics = [
            [{ expression = local.search_cpu_agent, id = "cpu", label = "" }],
            ["AWS/EC2", "CPUUtilization", "AutoScalingGroupName", local.asg_name, { stat = "Average", period = 300, label = "EC2 group average (5-min)" }],
            ["...", { stat = "Maximum", period = 300, label = "EC2 group max (5-min)" }],
          ]
          yAxis = { left = { min = 0, max = 100 } }
        }
      },
      {
        type = "metric", x = 8, y = 11, width = 8, height = 6
        properties = {
          title   = "Memory used % per instance (agent)"
          region  = local.r, view = "timeSeries", period = 60
          metrics = [[{ expression = local.search_mem, id = "mem", label = "" }]]
          yAxis   = { left = { min = 0, max = 100 } }
        }
      },
      {
        type = "metric", x = 16, y = 11, width = 4, height = 6
        properties = {
          title   = "Root disk used %"
          region  = local.r, view = "timeSeries", period = 60
          metrics = [[{ expression = local.search_disk, id = "disk", label = "" }]]
          yAxis   = { left = { min = 0, max = 100 } }
        }
      },
      {
        type = "metric", x = 20, y = 11, width = 4, height = 6
        properties = {
          title   = "CPU credit balance (t3, group min)"
          region  = local.r, view = "timeSeries", period = 300
          metrics = [["AWS/EC2", "CPUCreditBalance", "AutoScalingGroupName", local.asg_name, { stat = "Minimum" }]]
        }
      },

      # ------------------------------------------------------------ 3 + 4. traffic and outcomes
      { type = "text", x = 0, y = 17, width = 24, height = 1, properties = { markdown = "## 3. How many requests reach the ALB?  4. Are they succeeding? (Target_* = our app answered; ELB_* = the load balancer answered itself)" } },
      {
        type = "metric", x = 0, y = 18, width = 8, height = 6
        properties = {
          title   = "ALB RequestCount (sum per minute)"
          region  = local.r, view = "timeSeries", stat = "Sum", period = 60
          metrics = [["AWS/ApplicationELB", "RequestCount", "LoadBalancer", local.lb_dim, { label = "Requests routed to a target" }]]
          yAxis   = { left = { min = 0 } }
        }
      },
      {
        type = "metric", x = 8, y = 18, width = 8, height = 6
        properties = {
          title  = "Responses generated by the app (target)"
          region = local.r, view = "timeSeries", stat = "Sum", period = 60
          metrics = [
            ["AWS/ApplicationELB", "HTTPCode_Target_2XX_Count", "TargetGroup", local.tg_dim, "LoadBalancer", local.lb_dim, { label = "2xx", color = "#2ca02c" }],
            [".", "HTTPCode_Target_3XX_Count", ".", ".", ".", ".", { label = "3xx" }],
            [".", "HTTPCode_Target_4XX_Count", ".", ".", ".", ".", { label = "4xx (rejected input)", color = "#ff7f0e" }],
            [".", "HTTPCode_Target_5XX_Count", ".", ".", ".", ".", { label = "5xx (app failure)", color = "#d62728" }],
          ]
          yAxis = { left = { min = 0 } }
        }
      },
      {
        type = "metric", x = 16, y = 18, width = 8, height = 6
        properties = {
          title  = "Responses generated by the ALB + unsaved scans"
          region = local.r, view = "timeSeries", stat = "Sum", period = 60
          metrics = [
            ["AWS/ApplicationELB", "HTTPCode_ELB_4XX_Count", "LoadBalancer", local.lb_dim, { label = "ALB 4xx" }],
            [".", "HTTPCode_ELB_5XX_Count", ".", ".", { label = "ALB 5xx (502/503/504)", color = "#d62728" }],
            [local.metric_namespace, "HistoryWriteFailed", { label = "Scan OK but NOT saved (200 + warning)", color = "#9467bd" }],
          ]
          yAxis = { left = { min = 0 } }
        }
      },
      {
        type = "metric", x = 0, y = 24, width = 8, height = 6
        properties = {
          title  = "Target response time (seconds)"
          region = local.r, view = "timeSeries", period = 60
          metrics = [
            ["AWS/ApplicationELB", "TargetResponseTime", "LoadBalancer", local.lb_dim, { stat = "p95", label = "p95" }],
            ["...", { stat = "p50", label = "p50" }],
          ]
          yAxis = { left = { min = 0 } }
        }
      },
      {
        type = "alarm", x = 8, y = 24, width = 8, height = 6
        properties = {
          title  = "Alarm states"
          alarms = local.dashboard_alarm_arns
        }
      },
      {
        type = "log", x = 16, y = 24, width = 8, height = 6
        properties = {
          title  = "Scans and p95 by node (last range, from app logs)"
          region = local.r, view = "table"
          query  = "SOURCE '${local.app_log_group}' | filter event = \"request_completed\" and route = \"/api/scans\" and method = \"POST\" | stats count(*) as scans, pct(duration_ms, 95) as p95_ms by node_id"
        }
      },

      # ------------------------------------------------------------ 5. logs
      { type = "text", x = 0, y = 30, width = 24, height = 1, properties = { markdown = "## 5. Where are the logs? Log group `${local.app_log_group}` (one stream per instance ID) and `${local.bootstrap_log_group}`. Saved queries are under Logs Insights > Queries > `${local.name}/`." } },
      {
        type = "log", x = 0, y = 31, width = 16, height = 7
        properties = {
          title  = "Latest requests (copy a request_id from the UI into the saved 'find one request' query)"
          region = local.r, view = "table"
          query  = "SOURCE '${local.app_log_group}' | fields @timestamp, node_id, request_id, method, route, status, duration_ms, history_saved, error_code | filter event = \"request_completed\" and route != \"/health\" | sort @timestamp desc | limit 25"
        }
      },
      {
        type = "log", x = 16, y = 31, width = 8, height = 7
        properties = {
          title  = "Failures and degraded results"
          region = local.r, view = "table"
          query  = "SOURCE '${local.app_log_group}' | fields @timestamp, node_id, event, status, error_code | filter status >= 500 or event in [\"history_write_failed\", \"history_read_failed\", \"reputation_unavailable\", \"unhandled_error\"] | sort @timestamp desc | limit 20"
        }
      },

      # ------------------------------------------------------------ storage
      { type = "text", x = 0, y = 38, width = 24, height = 1, properties = { markdown = "## Storage: is RDS healthy? (connections near the limit = pool exhaustion; latency up with low CPU = storage or network; a Multi-AZ failover shows as a 1-2 min gap in these graphs plus HistoryWriteFailed counts)" } },
      {
        type = "metric", x = 0, y = 39, width = 6, height = 6
        properties = {
          title   = "RDS CPU %", region = local.r, view = "timeSeries", period = 60
          metrics = [["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", aws_db_instance.main.identifier, { stat = "Average" }]]
        }
      },
      {
        type = "metric", x = 6, y = 39, width = 6, height = 6
        properties = {
          title   = "RDS connections", region = local.r, view = "timeSeries", period = 60
          metrics = [["AWS/RDS", "DatabaseConnections", "DBInstanceIdentifier", aws_db_instance.main.identifier, { stat = "Maximum" }]]
        }
      },
      {
        type = "metric", x = 12, y = 39, width = 6, height = 6
        properties = {
          title   = "RDS free storage (bytes)", region = local.r, view = "timeSeries", period = 300
          metrics = [["AWS/RDS", "FreeStorageSpace", "DBInstanceIdentifier", aws_db_instance.main.identifier, { stat = "Minimum" }]]
        }
      },
      {
        type = "metric", x = 18, y = 39, width = 6, height = 6
        properties = {
          title = "RDS read / write latency (s)", region = local.r, view = "timeSeries", period = 60
          metrics = [
            ["AWS/RDS", "ReadLatency", "DBInstanceIdentifier", aws_db_instance.main.identifier, { stat = "Average" }],
            [".", "WriteLatency", ".", ".", { stat = "Average" }],
          ]
        }
      },
    ], local.nat_widgets)
  }

  # Outbound path: one NAT gateway per AZ. Port-allocation errors or dropped packets break bootstrap,
  # log shipping and secret refresh for that AZ's instance only.
  nat_widgets = concat(
    [{ type = "text", x = 0, y = 45, width = 24, height = 1, properties = { markdown = "## Outbound: NAT gateways (one per AZ). Errors here break image pulls, log shipping and SSM for that zone's instance; the ALB path is unaffected." } }],
    [for i, nat in aws_nat_gateway.main : {
      type = "metric", x = 12 * i, y = 46, width = 12, height = 6
      properties = {
        title = "NAT ${local.azs[i]}: errors, drops, active connections", region = local.r, view = "timeSeries", period = 60
        metrics = [
          ["AWS/NATGateway", "ErrorPortAllocation", "NatGatewayId", nat.id, { stat = "Sum", label = "Port allocation errors", color = "#d62728" }],
          [".", "PacketsDropCount", ".", ".", { stat = "Sum", label = "Packets dropped" }],
          [".", "ActiveConnectionCount", ".", ".", { stat = "Maximum", label = "Active connections (max)", yAxis = "right" }],
        ]
      }
    }],
  )
}
