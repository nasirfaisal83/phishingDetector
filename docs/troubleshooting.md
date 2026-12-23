# Troubleshooting runbook

## Method (same for every incident)

1. **Record** the time (UTC), symptom, affected requests (request IDs) and the last release (`terraform output image_ref`, `/health` → `release`).
2. **Reproduce** with a small synthetic input: `curl -i -F file=@samples/high-risk.txt "$ALB/api/scans"`.
3. **Locate the layer** with metrics and logs. Did the ALB answer (ELB_* codes), or did the app (Target_* codes)? Which node (`X-Demo-Node`, `node_id`)? Which dependency (`db_ms`, `error_code`)?
4. **Test one hypothesis at a time.**
5. **Apply the narrowest fix.**
6. **Verify** the original request and the recovery signal (target health, `/ready`, the alarm returning to OK).
7. **Write down** the elapsed time and what is still uncertain.

## Command sheet

```bash
set -a; source deploy.local.env; set +a             # profile + region for every command below
ALB=$(terraform -chdir=infra output -raw alb_url)
TG=$(terraform -chdir=infra output -raw target_group_arn)
ASG=$(terraform -chdir=infra output -raw asg_name)
LOG=$(terraform -chdir=infra output -raw log_group)

aws sts get-caller-identity
aws elbv2 describe-target-health --target-group-arn "$TG" \
  --query 'TargetHealthDescriptions[].[Target.Id,TargetHealth.State,TargetHealth.Reason,TargetHealth.Description]' --output table
aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" \
  --query 'AutoScalingGroups[0].Instances[].[InstanceId,AvailabilityZone,LifecycleState,HealthStatus]' --output table
aws autoscaling describe-scaling-activities --auto-scaling-group-name "$ASG" --max-items 5
aws logs tail "$LOG" --since 10m --format short
aws logs tail "$(terraform -chdir=infra output -raw bootstrap_log_group)" --since 30m --format short
curl -i "$ALB/health"; curl -i "$ALB/ready"
scripts/node_check.sh [instance-id]     # via SSM: service, container, local /health and /ready, digest, bootstrap tail
```

## Symptoms

| Symptom | First evidence | Next checks | Recovery |
|---|---|---|---|
| **Browser cannot reach the ALB** (timeout) | `curl -m 5 -i "$ALB/health"` from the reviewer machine; `curl -s https://checkip.amazonaws.com` | Is your current IP inside `allowed_cidrs`? Is the listener on 80 (or 443 if a certificate is set)? Is the ALB internet-facing in the public subnets, with the IGW route present? Are you using `http` vs. `https`? Certificate hostname or expiry? | Fix `allowed_cidrs` in tfvars, then plan and apply. Only that SG rule should change. |
| **EC2 running but target unhealthy** | `describe-target-health` reason: `Target.Timeout`, `Target.ResponseCodeMismatch`, `Target.FailedHealthChecks` | `scripts/node_check.sh <id>`: is `phishing-app.service` active, the container up, local `curl 127.0.0.1:8000/health` working? Bootstrap log: dnf, ECR pull, secret step (all of these need the NAT path). Does the image platform match (exec format error = arm64 image on x86)? SG: does the app allow 8000 from the ALB SG? | Restore the known-good digest (see [deployment.md](deployment.md#rollback)). If one node is bad, terminate it and let the ASG replace it. |
| **ALB 502** | `HTTPCode_ELB_5XX_Count`; target logs show nothing for that request ID | The target closed the connection or sent a malformed response. Is the container restarting (`journalctl -u phishing-app`)? Is there an OOM (`--memory 640m`)? | Fix the crash cause; systemd restarts the container automatically. |
| **ALB 503** | ELB 5xx; target group has 0 registered or healthy targets | Look at the ASG activities. Note that when **all** registered targets are unhealthy, the ALB **fails open** and routes to them anyway, so a 503 is not guaranteed. | Restore capacity: check the launch template digest, then run an instance refresh. |
| **ALB 504** | ELB 5xx plus `TargetResponseTime` near the idle timeout | A slow dependency: `db_ms`, `reputation_ms` in logs; RDS latency; CPU credits. | Find the slow dependency. The app bounds DB waits at 2–3 s, so 504s point to something else, such as CPU starvation. |
| **Application 5xx** | `HTTPCode_Target_5XX_Count`, `AppResponses5xx`; failure query 3 | Find the request ID → `error_code`, node, release. Is it on one node or both? Can it be reproduced locally with the same sample? | Roll back the release, or fix and re-release. |
| **Scan works, history fails** | `/health` 200, `/ready` 503; scan responses `history_saved: false`; `HistoryWriteFailed` alarm; `error_code` in logs | `db_unavailable`: is RDS available? Does the DB SG allow the app SG? DNS? `db_pool_timeout`: connections exhausted or network blackholed. `schema_missing` or `schema_version_mismatch`: run `db_init.py migrate`. `db_permission_denied`: grants. `db_secret_unreadable`: the secret file on the host (prestart log). TLS errors: CA bundle, `verify-full` hostname. | Fix that layer. History recovers **without restarting the app**: the pool reconnects, and a stuck pool is rebuilt after 5 s with no successes. Verify with a new scan → `history_saved: true` → visible in the list. |
| **Works on only one node** | Query 2 grouped by `node_id`; `X-Demo-Node` on failing responses | `node_check.sh` on both: compare digest, release, bootstrap result, secret step, agent status. | Terminate the odd node (the ASG replaces it from the same launch template), or run an instance refresh. |
| **Reputation unavailable** | `reputation_status: unavailable`, `reputation_unavailable` events | Live mode should be **off** on AWS. If it is on locally: key file present? quota (429)? outbound HTTPS? | Results stay local-only with a coverage warning. No points are added for a provider failure. Switch `REPUTATION_MODE=off`. |
| **Bootstrap stuck at dnf, ECR pull, SSM or secret step** (instance never becomes healthy; no `node_check.sh` access because SSM is unreachable) | Bootstrap log group (if anything arrived); ASG activities; EC2 console screenshot or serial log; NAT widget for that AZ | Is the NAT gateway in that AZ `available`? Does the app route table for that AZ have `0.0.0.0/0 → nat-…`? Is the app subnet associated with it? Any `ErrorPortAllocation`? Is app SG egress 443 present? A problem in only one AZ points to that zone's NAT or route. | Fix the route or NAT through Terraform (plan and apply), then terminate the stuck instance so the ASG relaunches it. |
| **RDS failover in progress** (planned drill or AWS-initiated) | RDS events (`Multi-AZ instance failover started/completed`); `/ready` 503; `history_saved: false` for 1–2 min; `db_unavailable` or `db_pool_timeout` in logs; `HistoryWriteFailed` alarm | `aws rds describe-db-instances … --query 'DBInstances[0].[DBInstanceStatus,AvailabilityZone,SecondaryAvailabilityZone]'`. The primary AZ changes after failover. Scans still return 200. | Usually nothing: the endpoint name follows the new primary, and the app reconnects on its own (stuck pools are rebuilt after 5 s). Verify with a new scan → `history_saved: true` and `/ready` 200. If it does not recover within about 5 minutes, check DNS resolution from a node and the DB SG. |
| **No logs or flat graphs** | Correct account, region and time range? | Generate known traffic (`scripts/smoke.sh`), wait 2–3 minutes. `node_check.sh`: agent status, docker log driver. IAM: log group ARNs. Outbound 443 through the same-AZ NAT gateway (route table, NAT state). `aws cloudwatch list-metrics --namespace CWAgent`. | Fix IAM or the agent, then restart the service (the awslogs driver reconnects). |
| **Slow uploads** | Client time vs. `TargetResponseTime` p95 vs. log `duration_ms` / `db_ms` | CPU and credits, memory, RDS latency, reputation timings. If client time ≫ target time, the cause is the network or the client. | Reproduce locally with `scripts/perf.py`; change one thing; compare the same workload. |

## Local rehearsal record (Compose, not AWS)

Two **local** database outage drills were run on 2026-12-18 by stopping only the Compose `db` service:

- **Short outage** (about 10 s): `/health` stayed 200 (5 ms); `/ready` returned 503 `db_pool_timeout` in 2.0 s; a scan returned score 70 with `history_saved: false` and a `history_write_failed` warning; `GET /api/scans` returned 503 `history_unavailable`; the CLI kept working. After `docker compose start db`, `/ready` was 200 within about 1 s and the next scan saved, with no app restart.
- **Longer outage** (about 45 s) **found a real bug.** After the DB returned, `/ready` was 200, but scans saved only intermittently (`T F T F T T`) for several seconds. The logs showed `db_pool_timeout`. The cause: psycopg's pool backs off exponentially between reconnect attempts. **Fix:** [storage.py](../backend/app/storage.py) discards a pool that has had no successful call for 5 s (rate-limited) and builds a fresh one on the next request. Unit tests are in [test_storage.py](../backend/tests/test_storage.py). **Re-run after the fix:** 3 scans during the outage were unsaved, then 12 of 12 scans right after restart were saved, and `/ready` returned 200 six times out of six.

This is the troubleshooting method in miniature: a symptom (intermittent unsaved), evidence (`error_code` in logs), a hypothesis (pool backoff), the narrowest fix, verification with the same workload, and a regression test.
