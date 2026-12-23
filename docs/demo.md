# Interview walkthrough (timed)

> **Timing is planned, not measured.** Re-time each segment during a rehearsal and update this page. The live AWS steps need the owner's authorization on the day. If provisioning fails, diagnose it live with [troubleshooting.md](troubleshooting.md). Any fallback screenshots must be labelled **"from rehearsal on <date>"**.

## Before the call (T−1 day to T−30 min)

- [ ] Foundation applied (`enable_app = false`), with `db_init.py secret` and `status` OK. Say openly that RDS was created in advance, which the PDF allows.
- [ ] Release pushed with `scripts/release.sh`; digest set in tfvars with `enable_app = true`; `terraform plan -out=app.tfplan` reviewed and saved.
- [ ] Your current public IP is in `allowed_cidrs`.
- [ ] Terminal tabs: (1) Terraform, (2) operator commands with `deploy.local.env` sourced, (3) tunnel. Browser: the AWS console in the right region, the dashboard URL, Logs Insights.
- [ ] Local Compose stack up (`make up`) as a fallback for the UI demo.
- [ ] Fallback screenshots from the last rehearsal, redacted and labelled.

## Run of show (about 45 minutes)

| Min | Step | Say | Do |
|---:|---|---|---|
| 0–4 | **Context** | The problem (decide whether to trust an email). The diagram. One email's path: browser → ALB → either node → analyze → one RDS write → response with request ID. | [architecture.md](architecture.md) diagram; `aws sts get-caller-identity`; the cost table in [cost.md](cost.md). |
| 4–6 | **Start the deploy** | "RDS, VPC and ECR exist from yesterday. Now Terraform creates the app tier: launch template, ASG of 2 across 2 AZs, ALB, monitoring." Point out that the plan adds only and RDS is not replaced. | `terraform -chdir=infra show app.tfplan \| less`, then `terraform -chdir=infra apply app.tfplan` |
| 6–12 | **Scanner while it provisions** | Walk the 70-point arithmetic. Show a 0 and a 25. "If VirusTotal were down, the score would be the same with a coverage warning. Missing checks never add or remove points." | `make scan FILE=samples/high-risk.txt`; `backend/.venv/bin/python -m app.cli samples/neutral.txt`; `... --json` |
| 12–14 | **Bootstrap explanation** | IMDSv2, no SSH, secret into tmpfs, pull by digest, systemd owns restarts, `/health` vs. `/ready`. | Show [user_data.sh.tftpl](../infra/templates/user_data.sh.tftpl) briefly. |
| 14–16 | **First-time schema** (if not done in advance) | "The DB is private. I tunnel through a node with SSM, TLS verify-full against the real RDS hostname." | `scripts/tunnel.sh` and `db_init.py migrate` |
| 16–20 | **Two healthy targets in two AZs** | Target health ≠ EC2 status. | `describe-target-health`; ASG instances with AZ; `curl -i $ALB/health` and `/ready` |
| 20–24 | **The app through the ALB** | Upload neutral and high-risk in the browser. Show the reasons, breakdown, saved status and request ID. Then the shared-data proof. | Browser at `$ALB`; `scripts/probe_shared.sh` (writer node ≠ reader node) |
| 24–30 | **Monitoring: the five questions** | Walk the dashboard top to bottom. Generate traffic and compare with `RequestCount`. Upload an unsupported file (for example `samples/expected.json`) to get a **target 4xx** (our 415 with a request ID) and explain how it differs from an **ELB 5xx**. | `scripts/smoke.sh $ALB`; dashboard; saved query 1 with the request ID from the UI → which node, which status, `db_ms` |
| 30–37 | **Instance-loss drill** (authorized) | "I terminate exactly one ASG member without lowering desired capacity. The ALB stops routing to it within about 30 s, and the ASG launches a replacement. I do not promise zero failed requests; the probe counts them." Meanwhile, explain the DB-failure design: liveness has no DB dependency, scans continue unsaved, and recovery needs no restart (show the local evidence). | `scripts/drill_instance.sh --yes-i-am-authorized` → watch target health and scaling activities → CSV summary; then read the earlier scan again |
| 37–42 | **DB failover drill** (optional, authorized; skip if short on time and show the rehearsal summary instead) | "The database has a synchronous standby in the other AZ. I force a failover: scans keep returning 200 but say *not saved* for a minute or two, then history comes back on the same endpoint without restarting anything. Committed scans are not lost." | `scripts/drill_db_failover.sh --yes-i-am-authorized` → primary AZ before/after, unsaved window, RDS events; then list history |
| 42–45 | **Wrap and teardown** | Evidence captured. Review the destroy plan. | `terraform -chdir=infra plan -destroy -out=destroy.tfplan`; `apply destroy.tfplan`; `scripts/post_destroy_check.sh <suffix>` (run again later) |

## Questions to expect, with short answers

- **Why an ASG for a fixed 2 instances?** Self-healing. ELB health checks plus the ASG replace a broken node automatically and spread it across AZs. Scaling is not the goal.
- **Why does `/health` not check the DB?** If it did, a DB outage would mark both nodes unhealthy and the ASG would replace healthy machines in a loop. `/ready` reports the DB separately.
- **What happens if RDS goes down?** It is Multi-AZ, so RDS promotes the standby in the other zone under the same DNS name, usually within 1–2 minutes, with no committed data lost. During that window scans still work and say "not saved", history returns 503 "unavailable" (different from "empty") and the `HistoryWriteFailed` alarm fires. Recovery needs no app restart, as proven locally, including a bug found and fixed in that drill. If both copies were lost, the same degraded mode would hold until the database returned.
- **How do the private instances reach ECR and SSM?** Through a NAT gateway in their own AZ. They have no public IP, so the ALB is the only way in. One NAT per AZ means a zone failure never cuts the other zone's outbound path. VPC endpoints would remove even that dependency but cost more at this size (about 7 interface endpoints per AZ).
- **Why HTTP?** No domain or certificate in this lab, synthetic data only, and access limited to the reviewer's IP. Setting `certificate_arn` turns on 443 with a TLS 1.3 policy and an 80→443 redirect.
- **How do you find a failing component?** First ask who answered: ELB_* vs. Target_* codes. Then which node, from `node_id` grouping. Then which dependency, from `error_code`, `db_ms` and `reputation_ms`. Each step is narrower than the last.
- **How do you roll back?** Put the previous digest in tfvars and apply. The instance refresh replaces nodes one at a time with auto-rollback. Verify the running digest on each node, not just the launch template.
- **How would you know whether to add ElastiCache?** Measure first. Local p95 is about 10–50 ms with no DB-read hotspot, so there is no measured need ([evidence.md](evidence.md)).

## Operator command sheet

```bash
set -a; source deploy.local.env; set +a
aws sts get-caller-identity
terraform -chdir=infra output
ALB=$(terraform -chdir=infra output -raw alb_url)
aws elbv2 describe-target-health --target-group-arn "$(terraform -chdir=infra output -raw target_group_arn)"
aws autoscaling describe-scaling-activities --auto-scaling-group-name "$(terraform -chdir=infra output -raw asg_name)" --max-items 5
aws logs tail "$(terraform -chdir=infra output -raw log_group)" --since 10m
curl -i "$ALB/health"
curl -i "$ALB/ready"
curl -sS -F file=@samples/high-risk.txt "$ALB/api/scans" | python3 -m json.tool
curl -sS "$ALB/api/scans?limit=5" | python3 -m json.tool
scripts/smoke.sh "$ALB"
scripts/probe_shared.sh
scripts/node_check.sh
scripts/drill_instance.sh --yes-i-am-authorized        # destructive: one node only, typed confirmation
scripts/drill_db_failover.sh --yes-i-am-authorized     # disruptive: forces RDS failover to the standby AZ
terraform -chdir=infra output -raw dashboard_url
```
