# Architecture

## One picture

```text
Local computer                            AWS, one Region (default us-east-1), two Availability Zones

CLI file ──> shared Python scanner        Reviewer's browser (allowed CIDRs only)
                                                     │ HTTP 80 (443 if a certificate is supplied)
Browser ──> Compose "app"                 ┌─ public subnets ───────────────────────────────────────────┐
              └──> PostgreSQL 17          │  Application Load Balancer (health: GET /health)           │
                                          │  NAT gateway AZ a                       NAT gateway AZ b   │
                                          └──────────┬──────────────────────────────────┬─────────────┘
                                          ┌─ private app subnets (no public IP) ──────────────────────┐
                                          │  EC2 AZ a  ── outbound via NAT a       EC2 AZ b ── via NAT b│
                                          │  one container: React UI + FastAPI :8000, same image digest│
                                          └──────────┬──────────────────────────────────┬─────────────┘
                                          ┌─ private DB subnets (local routes only) ───────────────────┐
                                          │  RDS PostgreSQL 17 primary  ══ sync ══  standby (other AZ)  │
                                          │  one endpoint DNS name, automatic failover, TLS verify-full │
                                          └────────────────────────────────────────────────────────────┘

Both EC2 instances belong to one Auto Scaling group (min = max = desired = 2).
ECR holds the image. Secrets Manager holds the app's DB password. SSM gives shell-free operator access (through NAT).
CloudWatch: ALB/target/EC2/RDS/NAT metrics, agent memory+disk, app logs (one stream per instance), alarms, dashboard.
```

## What happens to one email

1. The browser posts `multipart/form-data` with one `file` field to `POST /api/scans` on the same origin that served the UI.
2. The ALB forwards to a healthy target, with no stickiness. Either node can serve every request because nodes keep no local state.
3. The app reads the upload as a stream with a hard byte cap (default 2 MiB), detects `.txt` or `.eml`, and parses it in memory with Python's `email` package. Nothing is written to disk.
4. `app.scanner.analyze()` runs the link, sender, wording and attachment rules, plus an optional reputation lookup. It then applies category caps and returns findings, a breakdown, coverage and warnings. The CLI calls this same function.
5. The app tries **one** insert of a sanitized summary into RDS. If the insert fails, the verdict is still returned, with `history_saved: false` and an explicit warning. The app also logs a `history_write_failed` event, which a metric filter counts.
6. Every response carries a server-generated `X-Request-ID`. One JSON `request_completed` log line per request records that ID, route template, status, durations, node and release.

## Why each component

| Component | Why it is here | What it is not |
|---|---|---|
| **One container image** (React static build + FastAPI) | One artifact to build, pin by digest, deploy, roll back and debug. UI and API share an origin, so CORS is not needed. | Not microservices. The scanner is a library inside the API process. |
| **ALB** | Required by the assignment. Health-checks each node on `/health`, spreads requests, and gives target vs. ELB status-code metrics, which are key for troubleshooting. | No sticky sessions, so shared history is actually proven by reading from the other node. |
| **Auto Scaling group of 2** | "Two EC2 instances" becomes *self-healing*. If a node fails its ELB health check after the grace period, the ASG replaces it. Placement spans two AZs. | Not autoscaling on load. min = max = desired = 2 keeps cost fixed and the demo predictable. |
| **Private app subnets + one NAT gateway per AZ** | The instances have **no public IP**, so nothing on the internet can address them; the only inbound path is port 8000 from the ALB security group. Bootstrap and runtime still need outbound HTTPS (dnf, ECR, SSM, CloudWatch, Secrets Manager), which goes through the NAT gateway **in the same AZ**, so losing one zone never cuts the other zone's outbound path. NAT gateways exist only while the app tier does (`enable_app = true`). | Not VPC endpoints: those would cost more at this size (about 7 interface endpoints × 2 AZs) and NAT also covers the dnf repositories. |
| **RDS PostgreSQL, Multi-AZ (private)** | Required. Gives a shared history that survives node replacement. A synchronous **standby in the second AZ** takes over automatically under the same endpoint DNS name. `publicly_accessible = false`; DB subnets have no internet route; port 5432 is reachable only from the app security group. | Not a Multi-AZ *cluster* with readable standbys: the app needs no read scaling, and micro classes don't support it. |
| **Secrets Manager** | The master password is RDS-managed and never leaves AWS except into the operator helper. The app password lives in a dedicated secret that only the instance role can read. | No secret ever appears in Terraform variables, state, user data, the image or Git. |
| **SSM Session Manager** | Operator access (diagnostics, DB port-forward) without SSH keys, port 22 or a bastion. | |
| **CloudWatch** | ALB, EC2, ASG and RDS metrics are free and automatic. The agent adds memory and disk. Docker's `awslogs` driver ships app stdout. Metric filters turn log events into alarms. | Not a custom monitoring platform. |

## Health, readiness and replacement: three different questions

| Signal | Who asks | What it means | Depends on DB? |
|---|---|---|---|
| EC2 status checks | AWS | The VM and OS respond. | No |
| `GET /health` | ALB target group (every 15 s, 5 s timeout, 2 failures = unhealthy, 2 successes = healthy) and the ASG via `health_check_type = "ELB"` | This process can serve scans and its rules loaded (a startup self-test runs the 70-point fixture). | **No, on purpose.** If liveness depended on RDS, a database outage would mark *both* nodes unhealthy. The ASG would then replace healthy machines in a loop and scanning would stop too. |
| `GET /ready` | Operators, smoke test | History storage is reachable and the schema version matches. Returns 503 if not. | Yes |

Routing and replacement are separate mechanisms. The **ALB** stops routing to a target within about 30 s of failing checks. The **ASG** replaces an instance that is unhealthy by ELB checks once the 300 s grace period has passed. The grace period should be tuned from the measured bootstrap time, which is pending live measurement.

## Availability claim (and its limits)

- **Loss of one app node** is tolerated. The other target keeps serving. Requests in flight on the failed node, or routed to it before the health check notices, may fail. We do not promise zero errors; the drill script measures how many failed.
- **Loss of the RDS primary or its zone** is tolerated with a short history gap. RDS promotes the standby in the other AZ and repoints the same DNS name, usually within 1–2 minutes. Committed scans are not lost, because replication is synchronous. During the switch, scanning continues: `/health` stays 200, new scans return `history_saved: false` with a warning, history reads return 503 `history_unavailable`, and `/ready` returns 503. Afterwards, history recovers **without an app restart**: dead connections are dropped, and a stuck pool is rebuilt after 5 s with no successes. This recovery path is verified locally (see [evidence.md](evidence.md)); the live failover drill (`scripts/drill_db_failover.sh`) is pending.
- **Loss of a whole AZ** leaves one app node (in the surviving zone, with its own NAT gateway) and the database after failover. The ASG tries to relaunch the lost node; with only two subnets it can place it in the surviving AZ until the other zone returns.
- **Both RDS copies unavailable** (for example a regional problem): scanning continues, history is unavailable, and it recovers on its own when the database returns.
- **One Region.** No cross-region recovery. That is out of scope for a demo.

## Connection budget

Each node runs 2 uvicorn workers × a pool of 1–4 connections, so at most 8 connections per node and 16 across two nodes. Rolling refreshes and replacements never exceed 2 nodes (max healthy 100%). After a failover, connections are re-established to the new primary. `db.t4g.micro` allows roughly 80 or more connections, and the runtime role has `CONNECTION LIMIT 40`. Pool waits (2 s), connect (3 s) and statements (2 s) are all bounded, so a slow database degrades to "unsaved" rather than hanging requests.

## Deliberately not built

- Model training, LLM calls, sandboxing or executing attachments, following links, archive extraction.
- Queues, Kubernetes, ElastiCache (no measured need: local p95 is about 10–50 ms, see [evidence.md](evidence.md)), Gmail integration.
- Authentication. Shared history assumes one trusted reviewer group behind a CIDR allow-list. A public service would need auth, per-user authorization, retention rules and HTTPS everywhere.
