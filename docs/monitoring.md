# Monitoring and alerting

Everything here is Terraform ([infra/monitoring.tf](../infra/monitoring.tf), [infra/dashboard.tf](../infra/dashboard.tf)) and is created only with the app tier (`enable_app = true`). Open it with `terraform -chdir=infra output -raw dashboard_url`.

> **Live status: pending.** The dashboard JSON, alarms and queries pass `terraform validate` and mocked plan tests. No widget has been seen with real data yet. Metric dimensions, especially the CloudWatch agent's, must be confirmed on the first deployment.

## The dashboard answers the assignment's five questions

| # | Question | Widgets and signals | Aggregation | What to demonstrate |
|---|---|---|---|---|
| 1 | **Are the EC2 instances and the app healthy?** | `HealthyHostCount` / `UnHealthyHostCount` (target group); ASG `GroupInServiceInstances` vs. `GroupDesiredCapacity`; EC2 `StatusCheckFailed` per instance (SEARCH) | Min healthy, max unhealthy, 1 min | Two healthy targets, then a drop and recovery during the instance drill. **EC2 status OK ≠ app healthy**: the ALB check hits `/health` on the app itself. |
| 2 | **How much CPU and memory do they use?** | CPU per instance (agent `cpu_usage_active` SEARCH, plus EC2 `CPUUtilization` average/max for the ASG); `mem_used_percent`; `disk_used_percent` on `/`; `CPUCreditBalance` (t3 is burstable) | Avg/max, 1 min (agent) or 5 min (EC2 basic) | Per-node resource use. Healthy status does not guarantee low latency: a node can pass `/health` and still be CPU-starved. |
| 3 | **How many requests reach the ALB?** | `RequestCount` (load balancer) | Sum per minute | Send N requests with `scripts/smoke.sh` or `perf.py` and compare with the graph. This counts requests for which the ALB chose a target. Requests rejected earlier show up only in ELB 4xx. |
| 4 | **Are requests succeeding?** | `HTTPCode_Target_2XX/3XX/4XX/5XX_Count` (**our app** answered); `HTTPCode_ELB_4XX/5XX_Count` (**the ALB** answered itself); `TargetResponseTime` p50/p95; `HistoryWriteFailed` (log metric); alarm status widget | Sum, p95 | A bad upload gives a **target 4xx** (our 415 with a request ID). A dead target gives an **ELB 502/503**. A scan that returned 200 but was not saved shows up only in `HistoryWriteFailed`. |
| 5 | **Where are the logs?** | Log group `/phishing/<name>/app`, one stream per instance ID; `/phishing/<name>/bootstrap`; log-table widgets for latest requests and failures | n/a | Copy a request ID from the UI, find it with saved query 1, and name the instance and dependency involved. |
| + | **Is storage healthy?** | RDS `CPUUtilization`, `DatabaseConnections`, `FreeStorageSpace`, `ReadLatency` / `WriteLatency` | Avg/max | Connections near the limit point to pool exhaustion. Latency up with low CPU points to storage or network. A **Multi-AZ failover** shows as a 1–2 minute gap or dip in these graphs, `DatabaseConnections` rebuilding afterwards, and a burst of `HistoryWriteFailed`. Confirm with `aws rds describe-events`. |
| + | **Is the outbound path healthy?** | One widget per NAT gateway (per AZ): `ErrorPortAllocation`, `PacketsDropCount` (Sum), `ActiveConnectionCount` (Max) | Sum/max | Port-allocation errors or drops in one AZ explain that zone's instance failing to pull images, ship logs or reach SSM, while the ALB path still works. |

SEARCH expressions keyed on the ASG name mean a **replacement instance appears automatically**, with no dashboard edit.

### Why a graph may be empty (and is not broken)

- **Sparse error metrics:** ALB publishes `HTTPCode_*` only when there is a nonzero count. An empty 5xx graph almost always means zero.
- **Ingestion delay:** ALB and RDS take 1–3 minutes. EC2 basic metrics come at 5-minute periods. Agent metrics come every minute once the agent is running.
- **Time range:** widen it to 3 h or 12 h after a drill.
- **Wrong dimensions:** agent metrics use `AutoScalingGroupName` + `InstanceId` (configured in [cloudwatch-agent.json.tftpl](../infra/templates/cloudwatch-agent.json.tftpl)). If memory graphs are empty, check the actual dimensions with `aws cloudwatch list-metrics --namespace CWAgent`.
- **Region and account:** the dashboard is regional, so confirm the console region.
- **Zero vs. missing:** zero is a value. Missing means nothing was reported, for example because the agent is not running, IAM denied it or there was no outbound path.

## Logging contract

The app writes one JSON object per line to stdout. Docker's `awslogs` driver ships it in non-blocking mode with a 4 MB buffer, so a logging outage cannot block the app. The CloudWatch agent ships only the bootstrap log, so nothing is collected twice. Retention is 3 days.

| Event | When | Key fields |
|---|---|---|
| `request_completed` | once per HTTP request | `request_id`, `method`, `route` (template, never the raw path), `status`, `duration_ms`, `node_id`, `release`, plus scan fields on scan routes: `scan_id`, `score`, `verdict`, `history_saved`, `db_ms`, `reputation_status`, `reputation_ms` |
| `history_write_failed` | scan computed, insert failed | `request_id`, `scan_id`, `error_code` (`db_unavailable`, `db_pool_timeout`, `schema_missing`, …) |
| `history_write_skipped` | history disabled (no DB configured) | `request_id` |
| `history_read_failed` | list or detail read failed (503) | `request_id`, `error_code` |
| `reputation_unavailable` | provider failed (fake or real) | `request_id`, `reputation_status`, `error_code` |
| `unhandled_error` | sanitized 500 | `request_id`, `error_code=internal_error`, exception class only |
| `history_read` | a history list or detail was served (not stored in the DB) | `request_id`, `route` |
| `startup` / `shutdown` | process start and graceful stop | `release`, `node_id`, rules version, history on/off |

**Never logged:** request bodies, email fields, filenames, URLs, hashes, headers, keys, provider responses, connection strings. Enforced by an allow-list formatter and tested with a unique marker.

## Saved Logs Insights queries

These appear under *Logs Insights → Queries → `<name>/`*:

1. `1-find-one-request`: replace `REPLACE_WITH_REQUEST_ID` with the UI's request ID.
2. `2-scan-traffic-and-p95-by-node`: scans and p95 per node in 5-minute bins. It proves both nodes take traffic.
3. `3-failures-and-degraded-results`: `status >= 500`, write and read failures, reputation failures, unhandled errors.
4. `4-bootstrap-and-node-identity`: bootstrap steps, instance ID, AZ, release and node alias.

The CLI equivalent:

```bash
aws logs start-query --log-group-name "$(terraform -chdir=infra output -raw log_group)" \
  --start-time $(( $(date +%s) - 900 )) --end-time $(date +%s) \
  --query-string 'fields @timestamp, node_id, status, route | filter request_id = "<id>"'
aws logs get-query-results --query-id <id-from-above>
aws logs tail "$(terraform -chdir=infra output -raw log_group)" --since 10m --format short
```

## Alarms

| Alarm | Condition | Missing data | Why this setting |
|---|---|---|---|
| `healthy-targets-below-N` | `HealthyHostCount` min < N for 2 × 60 s | **breaching** | If the target group stops reporting, losing visibility of capacity is itself an incident. |
| `in-service-below-N` | ASG `GroupInServiceInstances` < N for 3 × 60 s | breaching | Checks capacity independently of the ALB, for when target metrics disappear. |
| `target-5xx` | `HTTPCode_Target_5XX_Count` sum ≥ 2 in 5 min | notBreaching | Sparse metric: no data means no errors. A threshold of 2 avoids paging on one stray error at demo traffic levels. |
| `alb-5xx` | `HTTPCode_ELB_5XX_Count` sum ≥ 2 in 5 min | notBreaching | Separates "no healthy target or timeout" from app errors. |
| `history-write-failed` | `HistoryWriteFailed` (log metric filter) ≥ 1 in 5 min | notBreaching | A 200 response can still hide an unsaved scan. Only this alarm sees it. |
| `rds-free-storage-low` | `FreeStorageSpace` < 2 GiB | breaching | Slow-burn capacity issue. |

Not every short failure will cross a threshold. For example, a single 502 during a node replacement does not alarm. The drill script's CSV is the precise record.

**Notifications (optional):** set `alarm_email` in tfvars to create an SNS topic and an email subscription. The recipient must click the confirmation link, and the address stays out of Git. Verify the state transition and the delivery separately. The dashboard and alarm states work without email.
