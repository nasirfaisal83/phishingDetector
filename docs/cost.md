# Cost estimate (us-east-1)

> **Status: estimate prepared 2026-12-18 from on-demand list prices as I understand them. These prices have not been verified against the live AWS Pricing pages or this account's bill.** Re-check each line in the AWS Pricing Calculator before the first apply, and check the account's free-tier or credit status in Billing. Budget alerts lag by hours and **do not cap charges**.

The assignment ceiling is **$100 for the whole exercise**, no card and no paid upgrade. The target is to stay under **$15**.

## Hourly rates by stage

| Item | Qty | Unit price (assumed) | $/hour |
|---|---|---|---:|
| **Foundation (stage 1)** | | | |
| RDS PostgreSQL `db.t4g.micro`, **Multi-AZ** (primary + standby) | 1 | $0.032/h | 0.0320 |
| RDS gp3 storage, Multi-AZ (billed for both copies) | 20 GB | $0.23/GB-month | 0.0063 |
| RDS automated backups (1 day) | ≤ 20 GB | free up to the DB size | 0 |
| Secrets Manager (RDS master + app) | 2 | $0.40/secret-month | 0.0011 |
| ECR storage (about 60 MB image, ≤ 5 kept) | < 0.3 GB | $0.10/GB-month | < 0.0001 |
| *Foundation subtotal* | | | **≈ 0.040** |
| **App tier (stage 2)** | | | |
| EC2 `t3.micro` (private, no public IP) | 2 | $0.0104/h | 0.0208 |
| EBS gp3 root | 2 × 10 GB | $0.08/GB-month | 0.0022 |
| **NAT gateways** (one per AZ) | 2 | $0.045/h | 0.0900 |
| NAT data processing (bootstrap pulls, logs, metrics; under 1 GB per rehearsal) | < 1 GB | $0.045/GB | < 0.01 |
| Public IPv4 addresses (2 NAT Elastic IPs + about 2 for the ALB) | 4 | $0.005/h | 0.0200 |
| ALB hours | 1 | $0.0225/h | 0.0225 |
| ALB LCUs (demo traffic, rounded up) | ≤ 1 | $0.008/LCU-h | 0.0080 |
| CloudWatch dashboard | 1 | $3/month (the first 3 may be free) | 0.0041 |
| CloudWatch alarms (6, standard resolution) | 6 | $0.10/alarm-month (the first 10 may be free) | 0.0008 |
| Custom metrics (about 9–14 agent series + 2 metric filters) | ≈ 14 | $0.30/metric-month (the first 10 may be free) | 0.0058 |
| Logs ingestion and storage (3-day retention) | < 0.1 GB | $0.50/GB ingested | < 0.001 |
| *App tier subtotal* | | | **≈ 0.18** |
| **Full stack** | | | **≈ $0.22/h (about $5.30/day)** |

The two resilience upgrades the owner chose cost about **$0.11/h together**:
- **NAT per AZ:** +$0.09/h for the gateways, +$0.01/h for their addresses, minus $0.01/h for the instances' public IPs that are gone.
- **Multi-AZ RDS:** +$0.016/h for the instance, plus the same again for storage.

NAT gateways are created only with the app tier, so a foundation left running overnight does not pay for them. A single shared NAT would save about $0.05/h, but then one zone's failure would cut the other zone's outbound path.

Not used on purpose: VPC interface endpoints (about 7 services × 2 AZs × $0.01/h would cost more than NAT here), detailed EC2 monitoring, high-resolution metrics, Container Insights.

## Planned usage

| Activity | Stack | Hours | Est. cost |
|---|---|---:|---:|
| Rehearsal 1 (first deploy, fix surprises, destroy) | full | 3 | $0.66 |
| Rehearsal 2 (timed run, drills including DB failover, evidence, destroy) | full | 3 | $0.66 |
| Foundation kept before the interview (optional; the PDF allows RDS in advance) | foundation | up to 72 | $2.88 |
| Interview (app tier live, then destroy) | full | 2 | $0.44 |
| Monthly-minimum effects (secret and dashboard proration, metrics that exist briefly) | n/a | n/a | < $1 |
| **Total** | | | **≈ $5–7** |

That leaves more than $90 of headroom against the ceiling. The largest risk is **forgetting to destroy**: a full stack left running for a month would cost about $160, which is over budget. Hence:

1. Set a teardown time for every rehearsal and run [teardown.md](teardown.md) immediately after.
2. Create an AWS Budget (for example $15, with alerts at 25/50/80%) **before** the first apply, if the account allows it without an upgrade.
3. After each destroy, run `scripts/post_destroy_check.sh` (it also checks NAT gateways and Elastic IPs) and look at Billing → Bills the next day.
4. Between sessions, set `enable_app = false` and apply. That removes the NAT gateways, ALB and instances (the most expensive part) while keeping the database.

## Previous spend

| Date | What | Cost |
|---|---|---|
| none yet | No AWS resource has been created by this project | $0 |

Update this table after each rehearsal using the actual figures from Billing.
